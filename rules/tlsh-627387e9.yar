rule Sightlines_tlsh_627387e9_vshell
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-627387e9"
        date = "2026-12-05"
        campaign = "tlsh-627387e9"
        family = "vshell"
        hash = "2c480b997ba32155761a8ebaca8f3e056ea03d6a4db2229016bb626b6e986d1a"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-627387e9.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "=[];return S&&(D.push(M(\"span\",{class:[\"vxe-checkbox--icon\",m?L.icon.TABLE_CHECKBOX_INDETERMINATE:y?" ascii
        $s1 = "b,m);const y=[];return _&&y.push(M(\"span\",{class:[\"vxe-radio--icon\",v?L.icon.TABLE_RADIO_CHECKED:L.i" ascii
        $s2 = "con.TABLE_RADIO_UNCHECKED]})),(x||u)&&y.push(M(\"span\",{class:\"vxe-radio--label\"},x?t.callSlot(x,m):h" ascii
        $s3 = " https://tinyurl.com/2p97mcze\",[hn.NOTICE_DROP_TRANSLATE_EXIST_COMPATIBLE_FLAG]:\"'translateExistComp" ascii
        $s4 = "IBLE_LEGACY_VUE_I18N]:\"Not compatible legacy VueI18n.\",[Gt.BRIDGE_SUPPORT_VUE_2_ONLY]:\"vue-i18n-brid" ascii
        $s5 = "),J=()=>A.value.keyField||e.optionId||\"_X_OPTION_KEY\",$=W=>{const ce=W[J()];return ce?encodeURICompo" ascii
        $s6 = " ${L.icon.BUTTON_DROPDOWN}`})])),M(Ta,{to:\"body\",disabled:ae?!Ce:!0},[M(\"div\",{ref:i,class:[\"vxe-but" ascii
        $s7 = "_FIXED\",w4=\"VXE_TABLE_CUSTOM_COLUMN_SORT\",kc=ft({name:\"VxeTable\",props:g6,emits:v6,setup(e,t){const{" ascii
        $s8 = "x`:\"\")}const H6=Nt[`${M1}-${W1}-colgroup`],z6=H6?H6.value:null;z6&&h.arrayEach(z6.children,m1=>{cons" ascii
        $s9 = "ntWidth,{boundingTop:Q,boundingLeft:he}=Kr(U),le=Q+ae-F,Pe=he+z-K;le>-10&&(E.style.top=`${Math.max(A" ascii
        $s10 = "null,M(\"i\",{class:[\"vxe-pager--jump-icon\",e.iconJumpPrev||L.icon.PAGER_JUMP_PREV]})]),$=j=>{const de" ascii
        $s11 = "icon\",e.iconJumpNext||L.icon.PAGER_JUMP_NEXT]})])},P=()=>{const j=b.value;return M(\"button\",{class:[" ascii
    condition:
        filesize < 2334106 and 12 of them
}
