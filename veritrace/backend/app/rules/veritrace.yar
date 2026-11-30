rule veritrace_synthetic_marker
{
    meta:
        description = "Harmless synthetic marker used by VERITRACE demos"
    strings:
        $m = "VERITRACE-SYNTHETIC-MARKER-NOT-MALWARE"
    condition:
        $m
}

rule veritrace_encoded_powershell
{
    meta:
        description = "Encoded PowerShell command line text"
    strings:
        $a = "powershell -enc" nocase
        $b = "powershell.exe -encodedcommand" nocase
        $c = "FromBase64String" nocase
    condition:
        any of them
}
