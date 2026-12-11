rule Sightlines_tlsh_11e193fb_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-11e193fb"
        date = "2026-12-08"
        campaign = "tlsh-11e193fb"
        family = ""
        hash = "117b4f462ca1ca18b206136c63dc03a2a8af07c3c6c0271c3029f9362a524e70"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-11e193fb.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  Object.defineProperty(window.__TAURI_INTERNALS__, 'transformCallback', {" ascii
        $s1 = "  Object.defineProperty(window.__TAURI_INTERNALS__, 'unregisterCallback', {" ascii
        $s2 = "Object.defineProperty(window.__TAURI_INTERNALS__.plugins, 'path', {" ascii
        $s3 = "  Object.defineProperty(window.__TAURI_INTERNALS__, 'runCallback', {" ascii
        $s4 = "  Object.defineProperty(window.__TAURI_INTERNALS__, 'callbacks', {" ascii
        $s5 = "A' } }).then((response) => window.__TAURI_INTERNALS__.runCallback(" ascii
        $s6 = "Software\\Microsoft\\EdgeUpdate\\Clients\\{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}" wide
        $s7 = "  Object.defineProperty(window.__TAURI_INTERNALS__, 'postMessage', {" ascii
        $s8 = "  Object.defineProperty(window.__TAURI_INTERNALS__, 'convertFileSrc', {" ascii
        $s9 = "  Object.defineProperty(window.__TAURI_INTERNALS__, 'invoke', {" ascii
        $s10 = "Object.defineProperty(window, '__TAURI_EVENT_PLUGIN_INTERNALS__', {" ascii
        $s11 = "  Object.defineProperty(window.__TAURI_INTERNALS__, 'ipc', {" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 8240208 and 12 of them
}
