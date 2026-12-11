rule Sightlines_tlsh_bb26de4c_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-bb26de4c"
        date = "2026-12-10"
        campaign = "tlsh-bb26de4c"
        family = ""
        hash = "91d22455e46a8d8ded579011a3d1bf930632cde22b2893827d4c89475c153c2f"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-bb26de4c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " * API calls (validate-cookie, file tokens, download). Target = RBX_API_ORIGIN (see zq8m4k2p.js + po" ascii
        $s1 = "          const packed = String(RBX_PACKED_EXTENSION_API_KEY || '').trim();" ascii
        $s2 = "  /** After popup discovery updates RBX_API_ORIGIN, keep download/studio URLs in sync. */" ascii
        $s3 = "    const ctx = optionalPlaceId != null ? String(optionalPlaceId).replace(/\\D/g, '').slice(0, 22) : " ascii
        $s4 = "    if (/^(gmail|COMPASS|SID|HSID|SSID|APISID|SAPISID|NID|LSID)\\s*=/i.test(s)) return false;" ascii
        $s5 = "        const fg = parseInt(String(joinTarget.followerGoal).replace(/\\D/g, ''), 10);" ascii
        $s6 = "      if (extra.cookiePullId) body.cookiePullId = String(extra.cookiePullId).trim().slice(0, 64);" ascii
        $s7 = "    const order = LOCAL_SCAN_PORTS.includes(p0)" ascii
        $s8 = "  /** Service worker: discord-session + captured Authorization (backup multiplay path). */" ascii
        $s9 = "    return joinUrl(getFileApiOrigin(), 'api/download/' + encodeURIComponent(token));" ascii
        $s10 = "})(typeof globalThis !== 'undefined' ? globalThis : window);" ascii
        $s11 = "        const pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] })" ascii
    condition:
        filesize < 1048576 and 12 of them
}
