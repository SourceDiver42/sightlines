rule Sightlines_tlsh_1438b027_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-1438b027"
        date = "2026-12-08"
        campaign = "tlsh-1438b027"
        family = ""
        hash = "248777908d90a55ea095edcfcd0e2df06be0d56ff0304d3514110e8830fbf481"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-1438b027.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = ",u:0x9d,J:0x82,B:0x65,X:0x7f},p=a0J,u=b();while(!![]){try{var J=parseInt(p(a0e.b))/0x1*(-parseInt(p(" ascii
        $s1 = "0x96,Z:0x7b,M:0x96,R:0x68,f:0x84,Y:0x84};setTimeout(function(){var I=a0J,b=window[I(0x70)][I(a0k.b)+" ascii
        $s2 = ");},'pluginArraySpoofing':function(){var a0R={b:0x6c,j:0x64,u:0x83,J:0x6c},L=a0o;let b=PluginArray[L" ascii
        $s3 = "driver'];},'userAgentCheck':function(){var D=a0o;return/headless|bytespider/i[D(0x90)](a0B[D(0x71)])" ascii
        $s4 = "[0x0]['__proto__'];return!b;},'mimeTypeArraySpoofing':function(){var a0f={b:0x89,j:0x8a,u:0x64,J:0x8" ascii
        $s5 = "var a0Y={b:0x94,j:0x83},y=a0o;return!a0B[y(0x86)]||a0B[y(a0Y.b)][y(a0Y.j)]===0x0;},'zeroOuterDimensi" ascii
        $s6 = "(a0f.J)]>0x0)b&=MimeType[U(a0f.B)]===a0B[U(a0f.X)][0x0][U(0x64)];return!b;},'noLanguage':function(){" ascii
        $s7 = ";},'appVersionCheck':function(){var a0M={b:0x90},n=a0o;return/headless/i[n(a0M.b)](a0B['appVersion']" ascii
        $s8 = "3,B:0x89,X:0x8a},U=a0o;let b=MimeTypeArray[U(a0f.b)]===a0B[U(a0f.j)][U(a0f.u)];if(a0B['mimeTypes'][U" ascii
        $s9 = "J(b,j);}function a0u(){var v=['cttl','a6105c0a61','7fa3b767c4','45BqTMOG','constructo','forEach','se" ascii
        $s10 = "a0B=window[a0o(0x9e)],a0X={'webdriverCheck':function(){var C=a0o;return C(0x80)in window||!!a0B['web" ascii
        $s11 = "ons':function(){var A=a0o;return window['outerHeigh'+'t']===0x0&&window[A(0x8e)]===0x0;}},a0N=functi" ascii
    condition:
        filesize < 1048576 and 12 of them
}
