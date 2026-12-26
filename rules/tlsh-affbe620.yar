rule Sightlines_tlsh_affbe620_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-affbe620"
        date = "2026-11-29"
        campaign = "tlsh-affbe620"
        family = ""
        hash = "8b5d8e9233e06451ba1bcee8d24d2edec0d332877a24fe6750e86ef94a2256e8"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-affbe620.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "SHA-256-Digest: MxWJcqU4d7Qhz+JZi42TyrFpljpJZLRe6InoU0mXkBg=" ascii
        $s1 = "SHA-256-Digest: 7IBr2nPH0Qy3Y4anlXVFmIE7uHGxv7hfPZnCGuw/8zM=" ascii
        $s2 = "SHA-256-Digest: 9LorZIvkbFGUV5ul0rdCNAf2N/OjYXF5PpbdqSPEjm8=" ascii
        $s3 = "SHA-256-Digest: HltRzeUVOWqfp2KQnPjKZYTMxWSzJdLuvup2F1/pXE0=" ascii
        $s4 = "SHA-256-Digest: jPUgLfF7g1fBbC7l9JDGWhVTUyy+jN37mcQFP4ezYq8=" ascii
        $s5 = "SHA-256-Digest: DQoUa1TevRWKQ1RbVIkq/43czvt5HAvJ+K4LxdlFhN8=" ascii
        $s6 = "SHA-256-Digest: CAYrf7wXEqEi8Q5JOduJOvYfM1W03UIvbnLP23mIx2k=" ascii
        $s7 = "SHA-256-Digest: IsPzdASU7VjqJc+jCy0fImM87td6FsBar/UOcR3rgno=" ascii
        $s8 = "SHA-256-Digest: ROFh5ElcrCz3hYBD6eZBjpV58N3ProJvmjcmIpaM4GY=" ascii
        $s9 = "SHA-256-Digest: hUMxsRfBPdjnuwYfc8eWqdVyheCq12Lok8R7RZb1QPg=" ascii
        $s10 = "SHA-256-Digest: rmMULUvmUmWdQcLb3dRlwBZ03PT1/+9gIu5zY7PrwZc=" ascii
        $s11 = "SHA-256-Digest: NcQlwtPNTOkjrRMCl4iqf3Lvi25h1TP+lAKdqJxpTh8=" ascii
    condition:
        filesize < 21205860 and 12 of them
}
