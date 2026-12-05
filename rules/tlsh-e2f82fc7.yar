rule Sightlines_tlsh_e2f82fc7_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-e2f82fc7"
        date = "2026-11-25"
        campaign = "tlsh-e2f82fc7"
        family = ""
        hash = "144cd228a0f7b381387669306c6e50352a25b912608ba37b8e42d9703eed691d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-e2f82fc7.json"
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
        filesize < 10029736 and 12 of them
}
