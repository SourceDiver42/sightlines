rule Sightlines_contacted_1977cdfc_hajime
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-1977cdfc"
        date = "2026-12-04"
        campaign = "contacted-1977cdfc"
        family = "hajime"
        hash = "051f18c33c0b076ed694a2371ff9ee9edbd387a314e5a89faad2c3d02c08c9ec"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-1977cdfc.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Failed to activate local multicast membership in FF02::1. (%d, %s)" ascii
        $s1 = "Load state (DHT): contains unrecognized part (len %u, type %u)" ascii
        $s2 = "TCP socket creation failed (family = %d)" ascii
        $s3 = "Dual-stack socket failed to enable, won't be able to receive from/send to IPv4 addresses" ascii
        $s4 = "invalid TCP handshake decrypted length: %d != %d" ascii
        $s5 = "rejecting lossless packet with out-of-range id %d" ascii
        $s6 = "Load state: contains unrecognized part (len %u, type %u)" ascii
        $s7 = "could not bind to TCP port %d (family = %d): %s" ascii
        $s8 = "crypto packet buffer size exceeded; rejecting packet of length %d" ascii
        $s9 = "failed to bind socket: %d, %s IP: %s port_from: %u port_to: %u" ascii
        $s10 = "concurrency problem: friend status message changed" ascii
        $s11 = "UDP enabled and proxy set: disabling UDP" ascii
    condition:
        filesize < 3655680 and 12 of them
}
