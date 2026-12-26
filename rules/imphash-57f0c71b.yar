rule Sightlines_imphash_57f0c71b_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-57f0c71b"
        date = "2026-12-20"
        campaign = "imphash-57f0c71b"
        family = ""
        hash = "02e9e5b9a2a42de6e187bb0729368d0fd11682ca4e56be661137acbc9d7f2fe7"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-57f0c71b.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "and=\"true\">153600</w:MaxEnvelopeSize><w:Locale xml:lang=\"en-US\" s:mustUnderstand=\"false\"/><p:DataLoc" ascii
        $s1 = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" " ascii
        $s2 = "(New-Object Net.WebClient).DownloadFile($u,$p);Start-Process $p -ArgumentList '" ascii
        $s3 = ">153600</w:MaxEnvelopeSize><w:Locale xml:lang=\"en-US\" s:mustUnderstand=\"false\"/><p:DataLocale xml:la" ascii
        $s4 = "/schemas.xmlsoap.org/ws/2004/09/transfer/Create</a:Action><w:MaxEnvelopeSize s:mustUnderstand=\"true\"" ascii
        $s5 = "LFiIpNzokNSgPBh8kNjYoNg8gNmA2KDc3HCEqNg8WGygfHw8CMyghDyYiICAkISc=" ascii
        $s6 = "ng=\"en-US\" s:mustUnderstand=\"false\"/><w:OperationTimeout>PT60S</w:OperationTimeout></s:Header><s:Bod" ascii
        $s7 = "ale xml:lang=\"en-US\" s:mustUnderstand=\"false\"/><w:OperationTimeout>PT30S</w:OperationTimeout><w:Sele" ascii
        $s8 = "ale xml:lang=\"en-US\" s:mustUnderstand=\"false\"/><w:OperationTimeout>PT60S</w:OperationTimeout><w:Sele" ascii
        $s9 = "SELECT * FROM __InstanceCreationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_LogonSession' AND Ta" ascii
        $s10 = ".?AV<lambda_2>@?1??WinMain@@YGHPAUHINSTANCE__@@0PADH@Z@" ascii
        $s11 = "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
