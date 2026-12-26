rule Sightlines_contacted_e266bf58_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-e266bf58"
        date = "2026-12-20"
        campaign = "contacted-e266bf58"
        family = ""
        hash = "09b7d4acf3ca2a053f454da4dffbdbf8274702267618d5e5c7e47df431bd57fe"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-e266bf58.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "and=\"true\">153600</w:MaxEnvelopeSize><w:Locale xml:lang=\"en-US\" s:mustUnderstand=\"false\"/><p:DataLoc" ascii
        $s1 = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" " ascii
        $s2 = "(New-Object Net.WebClient).DownloadFile($u,$p);Start-Process $p -ArgumentList '" ascii
        $s3 = ">153600</w:MaxEnvelopeSize><w:Locale xml:lang=\"en-US\" s:mustUnderstand=\"false\"/><p:DataLocale xml:la" ascii
        $s4 = "/schemas.xmlsoap.org/ws/2004/09/transfer/Create</a:Action><w:MaxEnvelopeSize s:mustUnderstand=\"true\"" ascii
        $s5 = "ng=\"en-US\" s:mustUnderstand=\"false\"/><w:OperationTimeout>PT60S</w:OperationTimeout></s:Header><s:Bod" ascii
        $s6 = "ale xml:lang=\"en-US\" s:mustUnderstand=\"false\"/><w:OperationTimeout>PT30S</w:OperationTimeout><w:Sele" ascii
        $s7 = "ale xml:lang=\"en-US\" s:mustUnderstand=\"false\"/><w:OperationTimeout>PT60S</w:OperationTimeout><w:Sele" ascii
        $s8 = "SELECT * FROM __InstanceCreationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_LogonSession' AND Ta" ascii
        $s9 = ".?AV<lambda_2>@?1??WinMain@@YGHPAUHINSTANCE__@@0PADH@Z@" ascii
        $s10 = "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">" ascii
        $s11 = ".exe';try{(New-Object Net.WebClient).UseDefaultCredentials=$false}catch{};" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2566300 and 3 of them
}
