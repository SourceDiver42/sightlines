rule Sightlines_tlsh_e33bb4a1_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-e33bb4a1"
        date = "2026-12-24"
        campaign = "tlsh-e33bb4a1"
        family = ""
        hash = "0af3afbfc4be398eb61c3b025449be9ffce3e61ffb3ee7ee7173ba7f5dd9518e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-e33bb4a1.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " !\"#$%%&'()*+,-../0123456789:;<=>?@ABCDEFGHIJKLLMNOPQRSTUVWXY[]_`bdefhjlnprtvz|~" wide
        $s1 = "eth_getBlockByNumbertransactionsfrom0x1D90d82519e12B66CBB81A53323F39ACF93C347Einputwww." ascii
        $s2 = "\\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\\bsrc/clipper.rs" ascii
        $s3 = "aW50c2VjdXJpdHksbWZld3NjLG1mZXVwZCxtZmV0cCxzeW1hbnRlYyxzeW1sY3N2YyxzbWMsbnMsY2NlcmFzZXIsbmlzLG5hdixz" ascii
        $s4 = "bSxjYXJib25ibGFjayxjYmRlZmVuc2UscmVwbWdyLHJlcHV0aWwsZWxhc3RpYy1hZ2VudCxlbGFzdGljZW5kcG9pbnQsd2lubG9n" ascii
        $s5 = "eSx3cnN1cHBvcnQsd2Vicm9vdHVwZGF0ZXIsd3JzY2FuLHdyd3NjLHdlYnJvb3RhdixzYmFtc3ZjLHNiYW11aSxzYmFtLHNiYW10" ascii
        $s6 = "ZmVlLFxub3J0b24sXHN5bWFudGVjLFxzb3Bob3MsXHBhbmRhLFx0cmVuZCBtaWNybyxcdHJlbmRtaWNybyxcYXZpcmEsXHdlYnJv" ascii
        $s7 = "ZW1zaXNvZnQsYTJlbWVyZ2VuY3ksYTJzY2FubmVyLGEydXBkLGEyY2FrZSxhMmF2LGEyYW50aSxhMmZpcmV3YWxsLGEyd3NjLGEy" ascii
        $s8 = "assertion failed: header.len() <= CHUNK_HEADER_MAX_SIZE/home/l8/.cargo/registry/src/index.crates.io-" ascii
        $s9 = "SYSTEM\\CurrentControlSet\\Enum\\PCIVEN_80EEVirtualBoxVEN_15ADVMwareVEN_1AF4VirtioVEN_1B36QEMU/Red HatV" ascii
        $s10 = "https://eth.blockscout.com/api/v2/addresses/0x1D90d82519e12B66CBB81A53323F39ACF93C347E/transactions?" ascii
        $s11 = "LHRtcHJveHksbnRydHNjYW4sb2Zjc2VydmljZSxwY2NudG1vbix0bWxpc3RlbixjYXZ3cCxjbWRhZ2VudCxjcGYsY2ZwLDM2MHJw" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 17325056 and 12 of them
}
