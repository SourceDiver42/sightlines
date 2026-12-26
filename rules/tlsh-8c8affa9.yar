rule Sightlines_tlsh_8c8affa9_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-8c8affa9"
        date = "2026-12-25"
        campaign = "tlsh-8c8affa9"
        family = ""
        hash = "3dd5b54680dad3187874e1fbea3cdc8659e39698e28b355da43eb4767ab7b25c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-8c8affa9.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "w[n])return M(\"doc-wsf\",{val:w[n].toString().substring(0,100)});if(n.match(/__\\$webdriverAsyncExecut" ascii
        $s1 = "entRects\",\"gcr\",[function(n,t){var r=/isHidden \\(<anonymous>\\:6\\:62\\)/.test(n.e_st);if(1366399157===" ascii
        $s2 = "unction(){try{var n=r[0].shadowRoot.querySelector(t);n&&n.childNodes.length>=1?M(\"bfs\",{val:n.childN" ascii
        $s3 = "t=!0;var n=C.Rt||(C.Rt=[]),t=new RegExp(m.On(\"wkf~pun`os{wrwwbsbbu{tbkbinrj{pbecunqbu{d~wubtt{tsf`bo" ascii
        $s4 = "\",2,15),e.fillStyle=\"rgba(102, 204, 0, 0.7)\",e.font=\"18pt Arial\",e.fillText(\"Cwm fjordbank glyphs ve" ascii
        $s5 = "m-\"+r],i=0;i<e.length;i++)y.Gn(w,e[i],function(n){if(e.indexOf(n.type)>-1)return M(\"wde\",{val:n.type" ascii
        $s6 = ")}return M(\"doc-cdc\",{val:n,ks:r.join(\",\")})}if(n.match(/__webdriver_script_f/)&&\"function\"==typeof " ascii
        $s7 = "\"clae-s\",{val:m.Ct(m.On(JSON.stringify({version:2}),9))})},t))return C.St=!0,M(\"clae\",{val:m.Ct(m.On" ascii
        $s8 = "unction(t){if(r++,i||100<r)return d.apply(this,arguments);var e,o={};try{null[0]()}catch(n){if(!n||!" ascii
        $s9 = "y.Gn(t,\"blur\",function(n){try{r||(w.querySelector(\"input:-webkit-autofill\")&&(r=!0),g.ct()&&b.getCom" ascii
        $s10 = "-qs\")},function(n,t){var r=/<anonymous>\\:2\\:21/.test(n.e_st)&&/<anonymous>\\:3\\:5/.test(n.e_st);retur" ascii
        $s11 = "92653589793\"),t=function(t){return eval(n+\" ** -100\")==+(\"1.9275814160560\"+t+\"e-50\")},r=t(204),e=t(1" ascii
    condition:
        filesize < 1048576 and 12 of them
}
