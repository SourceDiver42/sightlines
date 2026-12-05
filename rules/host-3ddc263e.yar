rule Sightlines_host_3ddc263e_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-3ddc263e"
        date = "2026-11-28"
        campaign = "host-3ddc263e"
        family = ""
        hash = "2b5bb44eeec2140ce682381280951bf3fcc654f93c359c607a5b6e0e9511a325"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-3ddc263e.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <img src=\"https://img.shields.io/badge/status-active-2ea44f?style=flat-square\">" ascii
        $s1 = "  <a href=\"https://dyhuiying.com/s/file\">" ascii
        $s2 = " admin rights are required for the overlay to attach." ascii
        $s3 = " Module Overview](#-module-overview)" ascii
        $s4 = "| Module | What it does | Hotkey |" ascii
        $s5 = " SEO Keywords](#-seo-keywords)" ascii
        $s6 = "| Privileges | Administrator |" ascii
        $s7 = " Key Features](#-key-features)" ascii
        $s8 = " Quick Start](#-quick-start)" ascii
        $s9 = "ogo=windows&logoColor=white\">" ascii
        $s10 = " Why Use It](#-why-use-it)" ascii
        $s11 = "  Windows Desktop Utility" ascii
    condition:
        filesize < 1048576 and 12 of them
}
