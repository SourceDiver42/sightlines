rule Sightlines_imphash_418252f9_remusstealer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-418252f9"
        date = "2026-12-21"
        campaign = "imphash-418252f9"
        family = "remusstealer"
        hash = "0281dd63ab83b6177adac6983f8bb4df3d306817c840af52d4f329d323940bbc"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-418252f9.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Created with ExeBundle: Community Edition (free for non-commercial use only) - see https://github.co" ascii
        $s1 = "Copyright(c) Meta Platforms, Inc. and affiliates." ascii
        $s2 = "Copyright (c) 2016-2026 Florian Muecke" ascii
        $s3 = "ExeBundle uses ZSTD compression. For full license terms call with " ascii
        $s4 = "Failed to create extraction directory. Tried Cache, Subdir, and Temp strategies." ascii
        $s5 = "Single executable application bundler for Windows" ascii
        $s6 = "SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE." ascii
        $s7 = " * Redistributions in binary form must reproduce the above copyright notice," ascii
        $s8 = "THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS \"AS IS\" AND" ascii
        $s9 = "ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED" ascii
        $s10 = "DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR" ascii
        $s11 = " * Redistributions of source code must retain the above copyright notice, this" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 26785870 and 12 of them
}
