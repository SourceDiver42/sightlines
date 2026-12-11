rule Sightlines_rich_header_hash_4c03eeb0_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-4c03eeb0"
        date = "2026-12-05"
        campaign = "rich_header_hash-4c03eeb0"
        family = ""
        hash = "a358fb3266d791392f628776f684fb6c28083c8a9c3258e378267c309a550fe9"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-4c03eeb0.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "/schemas.microsoft.com/SMI/2020/WindowsSettings\"><heapType>SegmentHeap</heapType></asmv3:windowsSett" ascii
        $s1 = "</requestedPrivileges></security></trustInfo><asmv3:application><asmv3:windowsSettings xmlns=\"http:/" ascii
        $s2 = "Copyright (C) 2021-2026 WindRoute Networks" wide
        $s3 = "es><requestedExecutionLevel level=\"requireAdministrator\" uiAccess=\"false\"></requestedExecutionLevel>" ascii
        $s4 = "TCP Port Forwarding and Relay Service" wide
        $s5 = "ings></asmv3:application></assembly>" ascii
        $s6 = "PortForward Forwarder" wide
        $s7 = "PortForwardService" wide
        $s8 = "PortForward.exe" wide
        $s9 = "BUTTONHUGE.BMP" ascii
        $s10 = "bKGDtRNSIEND" ascii
        $s11 = "h_x*LdEu=YH" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 34890752 and 12 of them
}
