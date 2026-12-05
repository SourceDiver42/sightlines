rule Sightlines_tlsh_7dd468ab_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-7dd468ab"
        date = "2026-11-28"
        campaign = "tlsh-7dd468ab"
        family = "mirai"
        hash = "00f1e82b227f7fc7438ac62ebcdf2045602eac94787014b4a24c475d9a11b6ae"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-7dd468ab.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "p.org/ws/2005/04/discovery/Probe</a:Action><a:MessageID>urn:uuid:0a6dc791-2be6-4991-9af1-454778a1917" ascii
        $s1 = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" " ascii
        $s2 = "USER-AGENT: Google Chrome/60.0.3112.90 Windows" ascii
        $s3 = "[TCP BYPASS ULTIMATE] 4-mode rotation: TFO -> SACK+ECN -> MPTCP -> URG+MIXED" ascii
        $s4 = "a</a:MessageID><a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To></s:Header><s:Body><Probe xm" ascii
        $s5 = "lns=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\"/></s:Body></s:Envelope>" ascii
        $s6 = "[TCP BYPASS ULTIMATE] Polymorphic flood loop started..." ascii
        $s7 = "SSH-2.0-paramiko_2.11.0 Python_3.9.16_Windows" ascii
        $s8 = "xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\"><s:Header><a:Action>http://schemas.xmlsoa" ascii
        $s9 = "[TCP BYPASS ULTIMATE] Creating socket..." ascii
        $s10 = "[TCP BYPASS ULTIMATE] FAILED: No raw socket" ascii
        $s11 = "SSH-2.0-OpenSSH_for_Windows_8.6 NT_10.0_19045" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
