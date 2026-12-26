rule Sightlines_tlsh_728ee66a_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-728ee66a"
        date = "2026-11-29"
        campaign = "tlsh-728ee66a"
        family = ""
        hash = "0363b50535bd21b17d7575cc6263b3a0be7177c72543b746bee845ab63123cbc"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-728ee66a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "SHA-256-Digest: HltRzeUVOWqfp2KQnPjKZYTMxWSzJdLuvup2F1/pXE0=" ascii
        $s1 = "SHA-256-Digest: 9UPWW2sdJR79vkmbAGNGZwtNg+IwpVluTlcK3kOjFSY=" ascii
        $s2 = "SHA-256-Digest: eF1PLeC+Xvf/+981dM85kzq5nrv8jGaIEmANIbQTLoY=" ascii
        $s3 = "SHA-256-Digest: IsPzdASU7VjqJc+jCy0fImM87td6FsBar/UOcR3rgno=" ascii
        $s4 = "SHA-256-Digest: z9ZLZabhAd0yuXYBX2p3tD7tKfbOT/tUjCL8+CVrCB8=" ascii
        $s5 = "SHA-256-Digest: dOdG92PlVi9reJII7jZaEAN7zhaC0RamtPFWoWSpXVM=" ascii
        $s6 = "SHA-256-Digest: 6E81nG9lruiiIJ3jzZtS8IKJN/m+uBM2CAIboLr0olw=" ascii
        $s7 = "SHA-256-Digest: Gmb9I8GBq1vYU1xW2NurX4EJr9HDA6Oj+IDt7/t0OsQ=" ascii
        $s8 = "SHA-256-Digest: WYVJhIUxBN9cNT4vaBoV/HkkdC+aLkaMKa8kjc5FzgM=" ascii
        $s9 = "SHA-256-Digest: z7Zn6FD964Wcg9V0ti3CXNfpwGg/dhLId3rZFQZRTh0=" ascii
        $s10 = "SHA-256-Digest: 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=" ascii
        $s11 = "SHA-256-Digest: mfRLG8nuUgx+UtgHr9Q5j3Q0bO5f0a5w39F/KcBzFeI=" ascii
    condition:
        filesize < 24557764 and 12 of them
}
