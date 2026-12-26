rule Sightlines_tlsh_26395fec_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-26395fec"
        date = "2026-12-02"
        campaign = "tlsh-26395fec"
        family = ""
        hash = "023d17706aef0bb32ac2dc07d49a954ad53468770ef3dcc2cea954bb2ba698c7"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-26395fec.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "veXObject(kEZj),AANp=IOns(0x12d);EzQj['Type']=0x1,EzQj[IOns(0x150)]();var AANp=IOns(0x12d);EzQj['Wri" ascii
        $s1 = "'}]};var wBSl=IOns(0x146),QwJl=wBSl[IOns(0x156)]('\\u264E\\u264E\\u264E\\u264E')['join'](''),syMl=new Ac" ascii
        $s2 = "'}]};var YyKp=IOns(0x158),AANp=IOns(0x12d),suBp=YyKp['split']('\\u264E\\u264E')['join'](''),AANp=IOns(" ascii
        $s3 = "',orvp=UvEp[IOns(0x13e)](IOns(0x131)),AANp=IOns(0x12d);function Qsyp(QMlq){var sOoq=IOns,MJfq=QMlq[s" ascii
        $s4 = "',gZJq=new ActiveXObject(gFWp),AANp=IOns(0x120),IaNq=orvp+'\\x5c'+Qsyp(IOns(0x11a)),AANp=IOns(0x120)," ascii
        $s5 = "Ooq(0x156)](''),oLiq=MJfq[sOoq(0x13c)](),IGZp=oLiq[sOoq(0x122)]('');return IGZp;}var AANp=IOns(0x120" ascii
        $s6 = "',gVGk=gBTj[IOns(0x156)]('\\u264E\\u264E\\u264E\\u264E')[IOns(0x122)](''),AANp=IOns(0x12d),IWJk=WScript[" ascii
        $s7 = "veXObject(AEYl),AANp=IOns(0x120);UzPl['Type']=0x1,UzPl[IOns(0x150)]();var AANp=IOns(0x120);UzPl[IOns" ascii
        $s8 = " AANp=IOns(0x120);gJhm[IOns(0x159)]=0x0,gJhm[IOns(0x13b)]=0x1;var AANp=IOns(0x120);gJhm['SaveToFile'" ascii
        $s9 = "YSxq,AUAq){var UPrq=kopp();return EXGq=function(wRuq,Yqwn){wRuq=wRuq-0x118;var Aszn=UPrq[wRuq];retur" ascii
        $s10 = "',oPtm=IOns(0x123),QQwm=oPtm[IOns(0x156)]('\\u264E\\u264E\\u264E\\u264E')[IOns(0x122)]('');UTCm['dataTyp" ascii
        $s11 = "x127))[IOns(0x122)](''))){}else{var AANp=IOns(0x120),wptn=WScript['ScriptName'],AANp=IOns(0x120),Qkk" ascii
    condition:
        filesize < 11784234 and 12 of them
}
