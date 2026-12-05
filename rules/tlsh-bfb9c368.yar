rule Sightlines_tlsh_bfb9c368_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-bfb9c368"
        date = "2026-12-04"
        campaign = "tlsh-bfb9c368"
        family = ""
        hash = "1d6fc6f53bf5efc9dd7c324e5627d105c84b0dc4132443489a3e3444a9a84edf"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-bfb9c368.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8" ascii
        $s1 = "/root/.config/systemd/user/network-dispatch.service" ascii
        $s2 = "/etc/udev/rules.d/99-network-dispatch.rules" ascii
        $s3 = "Cache-Control: no-cache, no-store, must-revalidate" ascii
        $s4 = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s" ascii
        $s5 = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6" ascii
        $s6 = "/etc/xdg/autostart/network-dispatch.desktop" ascii
        $s7 = "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13" ascii
        $s8 = "/etc/NetworkManager/dispatcher.d/99-net" ascii
        $s9 = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5" ascii
        $s10 = "/etc/systemd/system/network-dispatch.service" ascii
        $s11 = "/etc/systemd/system-generators/network-dispatch-gen" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
