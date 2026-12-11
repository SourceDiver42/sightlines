rule Sightlines_tlsh_b3a1ddc9_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-b3a1ddc9"
        date = "2026-12-07"
        campaign = "tlsh-b3a1ddc9"
        family = ""
        hash = "2b24851abdd6d384c28694b8a49a4fd594e05af1cb5eabfc303cfe089342df33"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-b3a1ddc9.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "User-Agent: Mozilla/4.0 (compatible; MSIE 5.0; Windows 98)" ascii
        $s1 = "SOFTWARE\\Classes\\TypeLib\\{F9043C88-F6F2-101A-A3C9-08002B2F49FB}\\1.2\\0\\win32" ascii
        $s2 = "SOFTWARE\\Classes\\TypeLib\\{9EA55529-E122-4757-BC79-E4825F80732C}" ascii
        $s3 = "SOFTWARE\\Classes\\TypeLib\\{CB1F2C0F-8094-4AAC-BCF5-41A64E27F777}" ascii
        $s4 = "Copyright (c) 1998-2009 by Joergen Ibsen, All Rights Reserved." ascii
        $s5 = "SELECT hostname, encryptedUsername, encryptedPassword FROM moz_logins" ascii
        $s6 = "CLSID\\{11C1D741-A95B-11d2-8A80-0080ADB32FF4}\\InProcServer32" ascii
        $s7 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall" ascii
        $s8 = "Software\\FTP Explorer\\FTP Explorer\\Workspace\\MFCToolBar-224" ascii
        $s9 = "Software\\GlobalSCAPE\\CuteFTP 6 Professional\\QCToolbar" ascii
        $s10 = "Software\\GlobalSCAPE\\CuteFTP 7 Professional\\QCToolbar" ascii
        $s11 = "Software\\GlobalSCAPE\\CuteFTP 8 Professional\\QCToolbar" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
