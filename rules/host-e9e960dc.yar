rule Sightlines_host_e9e960dc_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-e9e960dc"
        date = "2026-12-02"
        campaign = "host-e9e960dc"
        family = ""
        hash = "4b9af2f178f29f880c22c4e20b4278a01c2b7aeef912796c791f547bcbcf8dfa"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-e9e960dc.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "*\\G{2DF8D04C-5BFA-101B-BDE5-00AA0044DE52}#2.4#0#C:\\Program Files (x86)\\Common Files\\Microsoft Shared" wide
        $s1 = "*\\G{00020813-0000-0000-C000-000000000046}#1.6#0#C:\\Program Files (x86)\\Microsoft Office\\Office12\\EXC" wide
        $s2 = "EL.EXE#Microsoft Excel 12.0 Object Library" wide
        $s3 = "*\\G{000204EF-0000-0000-C000-000000000046}#4.0#9#C:\\PROGRA~2\\COMMON~1\\MICROS~1\\VBA\\VBA6\\VBE6.DLL#Visu" wide
        $s4 = "*\\G{00020430-0000-0000-C000-000000000046}#2.0#0#C:\\Windows\\SysWOW64\\stdole2.tlb#OLE Automation" wide
        $s5 = "Microsoft Office Excel 2003 Worksheet" ascii
        $s6 = "&H00000001={3832D640-CF90-11CF-8E43-00A0C911005A};VBE;&H00000000" ascii
        $s7 = "VersionCompatible32=\"393222000\"" ascii
        $s8 = "Document=ThisWorkbook/&H00000000" ascii
        $s9 = "Microsoft Office Excel Worksheet" ascii
        $s10 = "DocumentSummaryInformation" wide
        $s11 = "al Basic For Applications" wide
    condition:
        filesize < 2266112 and 12 of them
}
