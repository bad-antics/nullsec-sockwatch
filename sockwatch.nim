# ============================================================================
# NullSec SockWatch - Hardened Socket Connection Monitor
# Language: Nim (Python-like syntax with memory safety)
# Author: bad-antics
# License: NullSec Proprietary
# Security Level: Maximum Hardening
#
# Security Features:
# - Memory-safe by default (GC with safety)
# - Compile-time checking
# - No null pointer dereferences (Option types)
# - Bounds-checked arrays and strings
# - Effect system for tracking side effects
# - Strong typing with generics
# ============================================================================

import std/[os, strutils, strformat, tables, times, algorithm, options, sequtils, parseopt, terminal, net]

# ============================================================================
# Constants
# ============================================================================

const
  Version = "2.0.0"
  MaxConnections = 65536
  MaxPathLength = 4096
  MaxLineLength = 8192

const Banner = """
███████╗ ██████╗  ██████╗██╗  ██╗██╗    ██╗ █████╗ ████████╗ ██████╗██╗  ██╗
██╔════╝██╔═══██╗██╔════╝██║ ██╔╝██║    ██║██╔══██╗╚══██╔══╝██╔════╝██║  ██║
███████╗██║   ██║██║     █████╔╝ ██║ █╗ ██║███████║   ██║   ██║     ███████║
╚════██║██║   ██║██║     ██╔═██╗ ██║███╗██║██╔══██║   ██║   ██║     ██╔══██║
███████║╚██████╔╝╚██████╗██║  ██╗╚███╔███╔╝██║  ██║   ██║   ╚██████╗██║  ██║
╚══════╝ ╚═════╝  ╚═════╝╚═╝  ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝
                 bad-antics • Socket Connection Monitor
═══════════════════════════════════════════════════════════════════════════════
"""

# ============================================================================
# Custom Error Types (No Exceptions in Core Logic)
# ============================================================================

type
  ErrorKind = enum
    ekNone
    ekInvalidInput
    ekPermissionDenied
    ekNotFound
    ekParseError
    ekIoError

  Result[T] = object
    case isOk: bool
    of true:
      value: T
    of false:
      error: ErrorKind
      message: string

# Result constructors
proc ok[T](value: T): Result[T] =
  Result[T](isOk: true, value: value)

proc err[T](kind: ErrorKind, msg: string = ""): Result[T] =
  Result[T](isOk: false, error: kind, message: msg)

# ============================================================================
# Validated Types (Runtime Safety)
# ============================================================================

type
  ValidatedPid = distinct uint32
  ValidatedPort = distinct uint16
  ValidatedPath = distinct string

  ConnectionState = enum
    csEstablished = "ESTABLISHED"
    csListen = "LISTEN"
    csTimeWait = "TIME_WAIT"
    csCloseWait = "CLOSE_WAIT"
    csSynSent = "SYN_SENT"
    csSynRecv = "SYN_RECV"
    csFinWait1 = "FIN_WAIT1"
    csFinWait2 = "FIN_WAIT2"
    csClosing = "CLOSING"
    csLastAck = "LAST_ACK"
    csClosed = "CLOSED"
    csUnknown = "UNKNOWN"

  Protocol = enum
    protoTcp = "tcp"
    protoTcp6 = "tcp6"
    protoUdp = "udp"
    protoUdp6 = "udp6"

  # Main connection structure
  SocketConnection = object
    protocol: Protocol
    localAddr: string
    localPort: uint16
    remoteAddr: string
    remotePort: uint16
    state: ConnectionState
    pid: Option[uint32]
    processName: Option[string]
    inode: uint64

  # Analysis results
  ConnectionStats = object
    totalConnections: int
    established: int
    listening: int
    timeWait: int
    tcpCount: int
    udpCount: int
    uniqueRemotes: int
    suspiciousCount: int

  SecurityFinding = object
    severity: Severity
    category: string
    description: string
    connection: SocketConnection

  Severity = enum
    svCritical = "CRITICAL"
    svHigh = "HIGH"
    svMedium = "MEDIUM"
    svLow = "LOW"
    svInfo = "INFO"

# ============================================================================
# Validation Functions (Safe Constructors)
# ============================================================================

proc validatePid(raw: string): Result[ValidatedPid] =
  ## Safely parse and validate a PID
  if raw.len == 0 or raw.len > 10:
    return err[ValidatedPid](ekInvalidInput, "Invalid PID length")
  
  for c in raw:
    if c notin '0'..'9':
      return err[ValidatedPid](ekInvalidInput, "PID must contain only digits")
  
  try:
    let pid = parseUInt(raw)
    if pid == 0 or pid > uint32.high.uint:
      return err[ValidatedPid](ekInvalidInput, "PID out of range")
    return ok(ValidatedPid(pid))
  except ValueError:
    return err[ValidatedPid](ekInvalidInput, "Failed to parse PID")

proc validatePort(raw: string): Result[ValidatedPort] =
  ## Safely parse and validate a port number
  if raw.len == 0 or raw.len > 5:
    return err[ValidatedPort](ekInvalidInput, "Invalid port length")
  
  try:
    let port = parseUInt(raw)
    if port > 65535:
      return err[ValidatedPort](ekInvalidInput, "Port out of range")
    return ok(ValidatedPort(port))
  except ValueError:
    return err[ValidatedPort](ekInvalidInput, "Failed to parse port")

proc validatePath(raw: string): Result[ValidatedPath] =
  ## Safely validate a file path
  if raw.len == 0:
    return err[ValidatedPath](ekInvalidInput, "Empty path")
  if raw.len > MaxPathLength:
    return err[ValidatedPath](ekInvalidInput, "Path too long")
  
  # Check for null bytes
  if '\0' in raw:
    return err[ValidatedPath](ekInvalidInput, "Null byte in path")
  
  return ok(ValidatedPath(raw))

# ============================================================================
# Network Parsing (Bounds-Checked)
# ============================================================================

proc parseHexAddress(hex: string): string =
  ## Parse hex-encoded IP address from /proc/net/*
  ## Format: AABBCCDD (little-endian)
  if hex.len < 8:
    return "0.0.0.0"
  
  try:
    let ip = parseHexInt(hex[0..7])
    let a = (ip shr 0) and 0xFF
    let b = (ip shr 8) and 0xFF
    let c = (ip shr 16) and 0xFF
    let d = (ip shr 24) and 0xFF
    return fmt"{a}.{b}.{c}.{d}"
  except ValueError:
    return "0.0.0.0"

proc parseHexPort(hex: string): uint16 =
  ## Parse hex-encoded port
  try:
    return uint16(parseHexInt(hex))
  except ValueError:
    return 0

proc parseConnectionState(code: string): ConnectionState =
  ## Parse TCP state code to enum
  try:
    let state = parseHexInt(code)
    case state
    of 0x01: return csEstablished
    of 0x02: return csSynSent
    of 0x03: return csSynRecv
    of 0x04: return csFinWait1
    of 0x05: return csFinWait2
    of 0x06: return csTimeWait
    of 0x07: return csClosed
    of 0x08: return csCloseWait
    of 0x09: return csLastAck
    of 0x0A: return csListen
    of 0x0B: return csClosing
    else: return csUnknown
  except ValueError:
    return csUnknown

# ============================================================================
# Process Lookup (Safe I/O)
# ============================================================================

proc findProcessByInode(inode: uint64): Option[(uint32, string)] =
  ## Find process that owns a socket inode
  ## Returns (pid, name) or none
  let socketStr = fmt"socket:[{inode}]"
  
  let procDir = "/proc"
  if not dirExists(procDir):
    return none((uint32, string))
  
  for kind, path in walkDir(procDir):
    if kind != pcDir:
      continue
    
    let pidStr = path.splitPath.tail
    
    # Check if directory name is a number (PID)
    var isNum = true
    for c in pidStr:
      if c notin '0'..'9':
        isNum = false
        break
    
    if not isNum:
      continue
    
    # Check fd directory for matching socket
    let fdDir = path / "fd"
    if not dirExists(fdDir):
      continue
    
    try:
      for fdKind, fdPath in walkDir(fdDir):
        if fdKind != pcLinkToFile:
          continue
        
        try:
          let target = expandSymlink(fdPath)
          if target == socketStr:
            # Found it - get process name
            let commPath = path / "comm"
            var procName = "unknown"
            if fileExists(commPath):
              try:
                procName = readFile(commPath).strip()
              except IOError:
                discard
            
            return some((uint32(parseInt(pidStr)), procName))
        except OSError:
          continue
    except OSError:
      continue
  
  return none((uint32, string))

# ============================================================================
# Connection Parser
# ============================================================================

proc parseNetFile(protocol: Protocol): seq[SocketConnection] =
  ## Parse /proc/net/tcp, tcp6, udp, udp6
  result = @[]
  
  let filename = case protocol
    of protoTcp: "/proc/net/tcp"
    of protoTcp6: "/proc/net/tcp6"
    of protoUdp: "/proc/net/udp"
    of protoUdp6: "/proc/net/udp6"
  
  if not fileExists(filename):
    return result
  
  var lineNum = 0
  for line in lines(filename):
    inc lineNum
    if lineNum == 1:  # Skip header
      continue
    
    let parts = line.splitWhitespace()
    if parts.len < 10:
      continue
    
    # Parse local address:port
    let localParts = parts[1].split(':')
    if localParts.len != 2:
      continue
    
    # Parse remote address:port
    let remoteParts = parts[2].split(':')
    if remoteParts.len != 2:
      continue
    
    var conn = SocketConnection(
      protocol: protocol,
      localAddr: parseHexAddress(localParts[0]),
      localPort: parseHexPort(localParts[1]),
      remoteAddr: parseHexAddress(remoteParts[0]),
      remotePort: parseHexPort(remoteParts[1]),
      state: parseConnectionState(parts[3]),
      pid: none(uint32),
      processName: none(string),
      inode: 0
    )
    
    # Parse inode (field 9, 0-indexed)
    if parts.len > 9:
      try:
        conn.inode = parseUInt(parts[9])
      except ValueError:
        discard
    
    # Try to find owning process
    if conn.inode > 0:
      let procInfo = findProcessByInode(conn.inode)
      if procInfo.isSome:
        let (pid, name) = procInfo.get()
        conn.pid = some(pid)
        conn.processName = some(name)
    
    result.add(conn)

proc getAllConnections(): seq[SocketConnection] =
  ## Get all socket connections from all protocols
  result = @[]
  for proto in [protoTcp, protoTcp6, protoUdp, protoUdp6]:
    result.add(parseNetFile(proto))

# ============================================================================
# Statistics Analysis
# ============================================================================

proc analyzeStats(connections: seq[SocketConnection]): ConnectionStats =
  ## Analyze connection statistics
  var uniqueRemotes: Table[string, bool]
  
  result = ConnectionStats()
  result.totalConnections = connections.len
  
  for conn in connections:
    case conn.state
    of csEstablished:
      inc result.established
    of csListen:
      inc result.listening
    of csTimeWait:
      inc result.timeWait
    else:
      discard
    
    case conn.protocol
    of protoTcp, protoTcp6:
      inc result.tcpCount
    of protoUdp, protoUdp6:
      inc result.udpCount
    
    if conn.remoteAddr != "0.0.0.0" and conn.remoteAddr != "127.0.0.1":
      uniqueRemotes[conn.remoteAddr] = true
  
  result.uniqueRemotes = uniqueRemotes.len

# ============================================================================
# Security Analysis
# ============================================================================

const
  SuspiciousPorts = [4444'u16, 5555, 6666, 31337, 1234, 9001, 8080, 3389]
  PrivilegedPorts = 1024'u16

proc analyzeSecurityThreats(connections: seq[SocketConnection]): seq[SecurityFinding] =
  ## Analyze connections for security issues
  result = @[]
  
  for conn in connections:
    # Check for common backdoor ports
    if conn.remotePort in SuspiciousPorts:
      result.add(SecurityFinding(
        severity: svHigh,
        category: "Suspicious Port",
        description: fmt"Connection to known suspicious port {conn.remotePort}",
        connection: conn
      ))
    
    if conn.localPort in SuspiciousPorts and conn.state == csListen:
      result.add(SecurityFinding(
        severity: svCritical,
        category: "Backdoor Port",
        description: fmt"Listening on known backdoor port {conn.localPort}",
        connection: conn
      ))
    
    # Check for privileged port bindings without root
    if conn.localPort < PrivilegedPorts and conn.state == csListen:
      result.add(SecurityFinding(
        severity: svMedium,
        category: "Privileged Port",
        description: fmt"Service listening on privileged port {conn.localPort}",
        connection: conn
      ))
    
    # Check for established connections to external IPs
    if conn.state == csEstablished and conn.remoteAddr != "127.0.0.1" and 
       not conn.remoteAddr.startsWith("192.168.") and
       not conn.remoteAddr.startsWith("10.") and
       not conn.remoteAddr.startsWith("172."):
      result.add(SecurityFinding(
        severity: svLow,
        category: "External Connection",
        description: fmt"Established connection to external IP {conn.remoteAddr}",
        connection: conn
      ))
    
    # Check for processes without names (potentially hidden)
    if conn.pid.isSome and conn.processName.isNone:
      result.add(SecurityFinding(
        severity: svMedium,
        category: "Hidden Process",
        description: "Connection from process with unreadable name",
        connection: conn
      ))

# ============================================================================
# Output Formatting
# ============================================================================

proc setColor(fg: ForegroundColor) =
  stdout.setForegroundColor(fg)

proc resetColor() =
  stdout.resetAttributes()

proc printBanner() =
  setColor(fgRed)
  echo Banner
  resetColor()

proc printHeader(text: string) =
  setColor(fgCyan)
  echo fmt"\n[*] {text}"
  resetColor()

proc printSuccess(text: string) =
  setColor(fgGreen)
  echo fmt"[✓] {text}"
  resetColor()

proc printWarning(text: string) =
  setColor(fgYellow)
  echo fmt"[!] {text}"
  resetColor()

proc printError(text: string) =
  setColor(fgRed)
  echo fmt"[✗] {text}"
  resetColor()

proc printStats(stats: ConnectionStats) =
  printHeader("Connection Statistics")
  echo fmt"  Total Connections:    {stats.totalConnections}"
  echo fmt"  Established:          {stats.established}"
  echo fmt"  Listening:            {stats.listening}"
  echo fmt"  TIME_WAIT:            {stats.timeWait}"
  echo fmt"  TCP Connections:      {stats.tcpCount}"
  echo fmt"  UDP Connections:      {stats.udpCount}"
  echo fmt"  Unique Remote IPs:    {stats.uniqueRemotes}"

proc printConnections(connections: seq[SocketConnection], showAll: bool = false) =
  printHeader("Active Connections")
  
  let filtered = if showAll:
    connections
  else:
    connections.filterIt(it.state == csEstablished or it.state == csListen)
  
  echo fmt"  {'Proto':<8} {'Local Address':<24} {'Remote Address':<24} {'State':<12} {'PID':<8} {'Process':<20}"
  echo "  " & "-".repeat(100)
  
  for conn in filtered:
    let localStr = fmt"{conn.localAddr}:{conn.localPort}"
    let remoteStr = fmt"{conn.remoteAddr}:{conn.remotePort}"
    let pidStr = if conn.pid.isSome: $conn.pid.get() else: "-"
    let procStr = if conn.processName.isSome: conn.processName.get() else: "-"
    
    echo fmt"  {($conn.protocol):<8} {localStr:<24} {remoteStr:<24} {($conn.state):<12} {pidStr:<8} {procStr:<20}"

proc printFindings(findings: seq[SecurityFinding]) =
  if findings.len == 0:
    printSuccess("No security issues detected")
    return
  
  printHeader("Security Findings")
  
  let criticalCount = findings.filterIt(it.severity == svCritical).len
  let highCount = findings.filterIt(it.severity == svHigh).len
  let mediumCount = findings.filterIt(it.severity == svMedium).len
  
  echo fmt"  Critical: {criticalCount}"
  echo fmt"  High:     {highCount}"
  echo fmt"  Medium:   {mediumCount}"
  echo ""
  
  for finding in findings:
    let severityColor = case finding.severity
      of svCritical: fgRed
      of svHigh: fgRed
      of svMedium: fgYellow
      of svLow: fgCyan
      of svInfo: fgWhite
    
    setColor(severityColor)
    echo fmt"  [{$finding.severity}] {finding.category}"
    resetColor()
    echo fmt"    {finding.description}"
    let conn = finding.connection
    let procStr = if conn.processName.isSome: conn.processName.get() else: "unknown"
    echo fmt"    {conn.localAddr}:{conn.localPort} -> {conn.remoteAddr}:{conn.remotePort} ({procStr})"
    echo ""

proc printHelp() =
  echo """
NullSec SockWatch - Hardened Socket Connection Monitor

USAGE:
    nullsec-sockwatch [OPTIONS]

OPTIONS:
    -a, --all        Show all connections (not just ESTABLISHED/LISTEN)
    -s, --stats      Show statistics only
    -f, --findings   Show security findings only
    -p, --pid <PID>  Filter by process ID
    -h, --help       Show this help
    -v, --version    Show version

EXAMPLES:
    nullsec-sockwatch
    nullsec-sockwatch --all
    nullsec-sockwatch --pid 1234
    sudo nullsec-sockwatch --findings
"""

# ============================================================================
# Main Entry Point
# ============================================================================

proc main() =
  var showAll = false
  var statsOnly = false
  var findingsOnly = false
  var filterPid: Option[uint32] = none(uint32)
  
  # Parse command line arguments
  var p = initOptParser()
  while true:
    p.next()
    case p.kind
    of cmdEnd:
      break
    of cmdShortOption, cmdLongOption:
      case p.key
      of "a", "all":
        showAll = true
      of "s", "stats":
        statsOnly = true
      of "f", "findings":
        findingsOnly = true
      of "p", "pid":
        let pidResult = validatePid(p.val)
        if pidResult.isOk:
          filterPid = some(uint32(pidResult.value))
        else:
          printError("Invalid PID: " & p.val)
          quit(1)
      of "h", "help":
        printHelp()
        quit(0)
      of "v", "version":
        echo fmt"NullSec SockWatch v{Version}"
        quit(0)
      else:
        printError("Unknown option: " & p.key)
        printHelp()
        quit(1)
    of cmdArgument:
      discard
  
  printBanner()
  
  # Get all connections
  var connections = getAllConnections()
  
  # Filter by PID if specified
  if filterPid.isSome:
    connections = connections.filterIt(it.pid.isSome and it.pid.get() == filterPid.get())
  
  # Analyze
  let stats = analyzeStats(connections)
  let findings = analyzeSecurityThreats(connections)
  
  # Output based on mode
  if statsOnly:
    printStats(stats)
  elif findingsOnly:
    printFindings(findings)
  else:
    printStats(stats)
    printConnections(connections, showAll)
    printFindings(findings)
  
  # Summary
  let criticalCount = findings.filterIt(it.severity == svCritical).len
  if criticalCount > 0:
    printError(fmt"Found {criticalCount} critical security issues!")
  elif findings.len > 0:
    printWarning(fmt"Found {findings.len} security findings")
  else:
    printSuccess("Network connections appear secure")

when isMainModule:
  main()
