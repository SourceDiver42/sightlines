rule Sightlines_imphash_fe260456_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-fe260456"
        date = "2026-12-06"
        campaign = "imphash-fe260456"
        family = ""
        hash = "05f4ba87ed91247f230b100e4a1162ef53e08b86f40258172ab10df4999f102d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-fe260456.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "    err=8 = no address space. 32-bit target is near its 2GB limit;" wide
        $s1 = "[x] WriteProcessMemory failed err=%lu" wide
        $s2 = "    restart the game (a long skirmish with the mod can fill it)." wide
        $s3 = "[x] CreateRemoteThread failed err=%lu" wide
        $s4 = "[x] VirtualAllocEx failed err=%lu" wide
        $s5 = "8 8$8,8084888<8@8D8H8T8\\8d8h8l8p8t8" ascii
        $s6 = "POST /unload HTTP/1.0" ascii
        $s7 = " ra3copilot_log.txt " wide
        $s8 = " %ls / HTTP 17832 %ls" wide
        $s9 = "GET /ping HTTP/1.0" ascii
        $s10 = "[!] OpenProcess " wide
        $s11 = "[+] ra3copilot " wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 11 of them
}
