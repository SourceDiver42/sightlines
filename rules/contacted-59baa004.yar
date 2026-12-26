rule Sightlines_contacted_59baa004_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-59baa004"
        date = "2026-12-22"
        campaign = "contacted-59baa004"
        family = ""
        hash = "2f34299516c5f727854a0abaae9a3cdb3d26e7f694c718353b7547a6e7c7b0e4"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-59baa004.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "https://docs.google.com/uc?id=0BxsMXGfPIZfSVzUyaHFYVkQxeFk&export=download" ascii
        $s1 = "https://docs.google.com/uc?id=0BxsMXGfPIZfSTmlVYkxhSDg5TzQ&export=download" ascii
        $s2 = "https://docs.google.com/uc?id=0BxsMXGfPIZfSVlVsOGlEVGxuZVk&export=download" ascii
        $s3 = "http://freedns.afraid.org/api/?action=getdyndns&sha=a30fa98efc092684e8d1c5cff797bcc613562978" ascii
        $s4 = "https://www.dropbox.com/s/fzj752whr3ontsm/SSLLibrary.dll?dl=1" ascii
        $s5 = "https://www.dropbox.com/s/n1w4p8gc6jzo0sg/SUpdate.ini?dl=1" ascii
        $s6 = "multipart/mixed; boundary=\"=_NextPart_2rfkindysadvnqw3nerasdf\"" ascii
        $s7 = "https://www.dropbox.com/s/zhp1b06imehwylq/Synaptics.rar?dl=1" ascii
        $s8 = "multipart/alternative; boundary=\"=_NextPart_2rfkindysadvnqw3nerasdf\"" ascii
        $s9 = ")TOrtusShellChangeNotifierDriveAddGUIEvent" ascii
        $s10 = "multipart/related; type=\"multipart/alternative\"; boundary=\"=_NextPart_2relrfksadvnqindyw3nerasdf\"" ascii
        $s11 = "Unknown Message Part Type.5Invalid Encoding. UU only allows Body and Attachments" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 7322684 and 12 of them
}
