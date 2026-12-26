rule Sightlines_tlsh_7ce6c6f7_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-7ce6c6f7"
        date = "2026-12-10"
        campaign = "tlsh-7ce6c6f7"
        family = ""
        hash = "5e5c8f0b2598c833c1e3c807ac0e7bb6232ebc40cc4773becde2478b8011681c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-7ce6c6f7.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "t'](_0x452dae)['toString'](0x10))['slice'](-0x2);}return decodeURIComponent(_0x3ac62c);};var _0xb8b0" ascii
        $s1 = "soft\\x5cWindows\\x5cCurrentVersion\\x5cRun\\x5cSystemHealthMonitor';_0x4fa203[_0xc70ac3(0x48)]='\\x5c';_" ascii
        $s2 = "se{_0x377260=_0x501a94;}return _0x377260;}var SystemHealth=(function(){'use strict';var _0x242a1d=_0" ascii
        $s3 = ")]=_0x258921(0x12);_0x4fa203['flags']=_0x258921(0x35);_0x4fa203['runKey']='HKCU\\x5cSoftware\\x5cMicro" ascii
        $s4 = "78a['RhxWSG']=_0xb8b0e5;_0x178a['IadguL']={};_0x178a['GyWBPv']=!![];}var _0x651357=_0x57b763[0x0];if" ascii
        $s5 = "a4[_0x55c60d];_0x3d2da4[_0x55c60d]=_0x169707;_0x5af826+=String['fromCharCode'](_0x127d9b['charCodeAt" ascii
        $s6 = "78a['IadguL'][_0x170d2a];if(_0x501a94===undefined){if(_0x178a['bhePgH']===undefined){_0x178a['bhePgH" ascii
        $s7 = "4?_0x46937f*0x40+_0xfe22f9:_0xfe22f9,_0x5b4fe6++%0x4)?_0x545120+=String['fromCharCode'](0xff&_0x4693" ascii
        $s8 = "(_0x178a['EEKorC']!==_0x651357){_0x178a['IadguL']={};_0x178a['EEKorC']=_0x651357;}var _0x501a94=_0x1" ascii
        $s9 = "_0x22722d[_0x4f98bf];return _0x1cf4dc;}var _0x18fd8b=_0x4ac0;function _0x178a(_0x170d2a,_0x178ae6){_" ascii
        $s10 = "b1008=_0x545120['length'];_0x452dae<_0xeb1008;_0x452dae++){_0x3ac62c+='%'+('00'+_0x545120['charCodeA" ascii
        $s11 = "e5=function(_0x127d9b,_0x556b92){var _0x3d2da4=[],_0x55c60d=0x0,_0x169707,_0x5af826='';_0x127d9b=_0x" ascii
    condition:
        filesize < 1048576 and 12 of them
}
