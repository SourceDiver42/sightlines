rule Sightlines_host_5d56a655_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-5d56a655"
        date = "2026-12-24"
        campaign = "host-5d56a655"
        family = ""
        hash = "3e6c87009b1439430f9d180b0107d9616407b48371b55e3735a193ad220a0a9a"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-5d56a655.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "*\\G{2DF8D04C-5BFA-101B-BDE5-00AA0044DE52}#2.4#0#C:\\Program Files (x86)\\Common Files\\Microsoft Shared" wide
        $s1 = "\\OFFICE12\\MSO.DLL#Microsoft Office 12.0 Object Library" wide
        $s2 = "*\\G{00020813-0000-0000-C000-000000000046}#1.6#0#C:\\Program Files (x86)\\Microsoft Office\\Office12\\EXC" wide
        $s3 = "EL.EXE#Microsoft Excel 12.0 Object Library" wide
        $s4 = "*\\G{000204EF-0000-0000-C000-000000000046}#4.0#9#C:\\PROGRA~2\\COMMON~1\\MICROS~1\\VBA\\VBA6\\VBE6.DLL#Visu" wide
        $s5 = "*\\G{00020430-0000-0000-C000-000000000046}#2.0#0#C:\\Windows\\SysWOW64\\stdole2.tlb#OLE Automation" wide
        $s6 = "Microsoft Office Excel 2003 Worksheet" ascii
        $s7 = "&H00000001={3832D640-CF90-11CF-8E43-00A0C911005A};VBE;&H00000000" ascii
        $s8 = "VersionCompatible32=\"393222000\"" ascii
        $s9 = "Microsoft Office Excel Worksheet" ascii
        $s10 = "Sheet1=32, 32, 1525, 405, Z" ascii
        $s11 = "DocumentSummaryInformation" wide
    condition:
        filesize < 1390592 and 12 of them
}
