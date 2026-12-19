# Send one UDP datagram from a fixed local port and print what comes back
# to that port.  For a Windows host that is directly connected to the
# switch, where tools/livecheck.py --tddp cannot be used (for example from
# WSL, whose address translation changes the source port).
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File udpprobe.ps1 -Address ADDRESS
#
# The defaults are the UDP 1040 probe: the one packet the vendor image
# answers in the state it starts in, with 12 bytes to port 61000 of the
# sender.  The hardened image must stay silent.  Do not send it to a switch
# that runs the VENDOR image: there it opens the TDDP service until the
# next restart.
#
# Windows may ask whether PowerShell is allowed to receive from the
# network.  The answer does not matter for this probe: a reply to a
# datagram this script sent is let in either way.
param(
    [Parameter(Mandatory = $true)][string]$Address,
    [int]$Port = 1040,
    [int]$LocalPort = 61000,
    [string]$Hex = "010c01000000000012340000",
    [int]$WaitMs = 3000
)

$bytes = New-Object byte[] ($Hex.Length / 2)
for ($i = 0; $i -lt $bytes.Length; $i++) {
    $bytes[$i] = [Convert]::ToByte($Hex.Substring(2 * $i, 2), 16)
}

$client = New-Object System.Net.Sockets.UdpClient($LocalPort)
try {
    $client.Client.ReceiveTimeout = $WaitMs
    [void]$client.Send($bytes, $bytes.Length, $Address, $Port)
    $from = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    try {
        $data = $client.Receive([ref]$from)
        $text = ($data | ForEach-Object { $_.ToString("x2") }) -join ""
        $who = if ($from.Address.ToString() -eq $Address) { "the address asked" } else { "ANOTHER address" }
        "answer: $($data.Length) bytes from port $($from.Port) of ${who}: $text"
    }
    catch {
        $e = $_.Exception
        while ($e.InnerException) { $e = $e.InnerException }
        if ($e.SocketErrorCode -eq "TimedOut") { "nothing came back in $WaitMs ms" }
        elseif ($e.SocketErrorCode -eq "ConnectionReset") { "the far end refused the datagram (ICMP port unreachable)" }
        else { "error: " + $e.Message }
    }
}
finally {
    $client.Close()
}
