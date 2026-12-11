rule Sightlines_tlsh_8c8affa9_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-8c8affa9"
        date = "2026-12-09"
        campaign = "tlsh-8c8affa9"
        family = ""
        hash = "3dd5b54680dad3187874e1fbea3cdc8659e39698e28b355da43eb4767ab7b25c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-8c8affa9.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "w[n])return M(\"doc-wsf\",{val:w[n].toString().substring(0,100)});if(n.match(/__\\$webdriverAsyncExecut" ascii
        $s1 = "t)&&/pollRaf/.test(u.e_st),f=function(n){var t=!1;try{var r=new RegExp(\"at <anonymous>\\\\:(\\\\d+)\\\\:7$" ascii
        $s2 = "es,a=0;a<i.length;a++){var u=i[a];if(\"DIV\"===u.nodeName){var o=u.style.cssText,c=/position:\\s*fixed/" ascii
        $s3 = "entRects\",\"gcr\",[function(n,t){var r=/isHidden \\(<anonymous>\\:6\\:62\\)/.test(n.e_st);if(1366399157===" ascii
        $s4 = "unction(){try{var n=r[0].shadowRoot.querySelector(t);n&&n.childNodes.length>=1?M(\"bfs\",{val:n.childN" ascii
        $s5 = "t=!0;var n=C.Rt||(C.Rt=[]),t=new RegExp(m.On(\"wkf~pun`os{wrwwbsbbu{tbkbinrj{pbecunqbu{d~wubtt{tsf`bo" ascii
        $s6 = "NMASKED_VENDOR_WEBGL),a.wgr=u.getParameter(o.UNMASKED_RENDERER_WEBGL)}catch(n){a.wge=\"err\"}if(r)retu" ascii
        $s7 = "etOwnPropertyNames(b);if(r.length>2500)return C.Tt=!0,!0;for(var e=[],i=Math.max(0,r.length-150),a=r" ascii
        $s8 = "\",2,15),e.fillStyle=\"rgba(102, 204, 0, 0.7)\",e.font=\"18pt Arial\",e.fillText(\"Cwm fjordbank glyphs ve" ascii
        $s9 = "})})}catch(n){}}();!function(){var n=\"sti\",r=0,e=C.Hn?1e3:C.Vn?100:300,i=!1;try{var a=/at\\scallFunct" ascii
        $s10 = "m-\"+r],i=0;i<e.length;i++)y.Gn(w,e[i],function(n){if(e.indexOf(n.type)>-1)return M(\"wde\",{val:n.type" ascii
        $s11 = ")}return M(\"doc-cdc\",{val:n,ks:r.join(\",\")})}if(n.match(/__webdriver_script_f/)&&\"function\"==typeof " ascii
    condition:
        filesize < 1048576 and 12 of them
}
