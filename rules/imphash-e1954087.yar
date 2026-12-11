rule Sightlines_imphash_e1954087_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-e1954087"
        date = "2026-12-07"
        campaign = "imphash-e1954087"
        family = ""
        hash = "6da8f30005b5edecb76d395d64e883a933f29c59afcde6a59fe786ecbcf51b39"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-e1954087.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "    <asmv3:windowsSettings xmlns=\"http://schemas.microsoft.com/SMI/2020/WindowsSettings\">" ascii
        $s1 = "C:\\Windows\\System32\\ComputerDefaults.exe" wide
        $s2 = "<assembly xmlns:asmv3=\"urn:schemas-microsoft-com:asm.v3\" xmlns=\"urn:schemas-microsoft-com:asm.v1\" ma" ascii
        $s3 = "AFLG_[tk]ZZMF\\~MZ[AGFtlMNI]D\\iXXxGGD(" wide
        $s4 = "      <heapType>SegmentHeap</heapType>" ascii
        $s5 = "C:\\Windows\\System32\\winver.exe" wide
        $s6 = "201ef99a-7fa0-444c-9399-19ba84f12a1a" wide
        $s7 = "Ebexem`evi\\~coXd~imhMxx~enyxi@e" ascii
        $s8 = "K.$DbgUiSetThreadDebugObject" ascii
        $s9 = "root\\Microsoft\\Windows\\Defender" wide
        $s10 = "\\System32\\RuntimeBroker.exe" wide
        $s11 = "S{mMzxvlkzm[ssQpkvyv|~kvpq" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
