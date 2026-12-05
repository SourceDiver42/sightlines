rule Sightlines_tlsh_35100f38_agenttesla
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-35100f38"
        date = "2026-11-26"
        campaign = "tlsh-35100f38"
        family = "agenttesla"
        hash = "134331cd69f1b72dd8c517ecfbec8bfc69526b53aeac863a949cd560cf851237"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-35100f38.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "6\\u2646\\u2646\");var w1Le=kKZd.split(\"?\").join(\"\");var YyOe=w1Le.split(\"!\").join(\"\");var YAlf=YyOe.sp" ascii
        $s1 = "';}function Ehxg(YEpg){var Acsg=Math.floor(Math.random()*100);var cCme=Acsg;return cCme;}try{var E9o" ascii
        $s2 = "';}function IqGh(cOyh){var ElBh=cOyh.split(\"\");var YIth=ElBh.reverse();var Agwh=YIth.join(\"\");return" ascii
        $s3 = "';}var wTDc=AYIc.split(\"~\").join(\"\");var YqGc=wTDc.split(\" \").join(\"\");var sOyc=YqGc.split(\"\\u2646\")" ascii
        $s4 = "';}var w3if=A8nf.split(\"\\u2646\").join(\"\");var Qqbf=w3if.split(\"#\").join(\"\");var sYdf=Qqbf.split(\"$\")" ascii
        $s5 = "';}var w1Le=A6Qe.split(\"?\").join(\"\");var YyOe=w1Le.split(\"!\").join(\"\");var YAlf=YyOe.split(\"~\").join" ascii
        $s6 = "';}var A8nf=YAlf.split(\" \").join(\"\");var w3if=A8nf.split(\"\\u2646\").join(\"\");var Qqbf=w3if.split(\"#\")" ascii
        $s7 = "';}var sYdf=Qqbf.split(\"$\").join(\"\");var Ml6e=sYdf.split(\"%\").join(\"\");var Qi3c=Ml6e.split(\"^\").join" ascii
        $s8 = "';}var sQ5c=Qi3c.split(\"&\").join(\"\");var MdYc=sQ5c.split(\"*\").join(\"\");var cAPd=MdYc.split(\">\").join" ascii
        $s9 = "';}var Qi3c=Ml6e.split(\"^\").join(\"\");var sQ5c=Qi3c.split(\"&\").join(\"\");var MdYc=sQ5c.split(\"*\").join" ascii
        $s10 = "';}oDS.Run(QsIf.split(\"\\u2646\\u2646\\u2646\").join(\"\")+\" \"+MvLh.split(\"\\u2646\\u2646\\u2646\").join(\"\"),0" ascii
        $s11 = "';}var Ik5f=WScript.CreateObject(\"\\u2646\\u2646\\u2646\\u2646\\u2646\\u2646\\u2646\\u2646\\u2646\\u2646\\u2646" ascii
    condition:
        filesize < 10015140 and 12 of them
}
