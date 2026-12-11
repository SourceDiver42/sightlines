rule Sightlines_tlsh_07ce1335_vshell
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-07ce1335"
        date = "2026-12-05"
        campaign = "tlsh-07ce1335"
        family = "vshell"
        hash = "a453ba4eef87c537bcf3e534fae495390391d1450036feeb6aa007e9729193b8"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-07ce1335.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "DQuMjQ0YS4xMjcuMTI3IDAgMCAxLS4wMi4xNzV6IiBmaWxsPSIjOEM4QzhDIiBmaWxsLXJ1bGU9Im5vbnplcm8iLz48L3N2Zz4='" ascii
        $s1 = "t:()=>me})]})])},maxCount:D.value!==\"horizontal\"||e.disabledOverflow?Ho.INVALIDATE:Ho.RESPONSIVE,ssr" ascii
        $s2 = "GhlaWdodD0iMTYiIHZpZXdCb3g9IjAgMCAxNiAxNiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj48cGF0aCBkP" ascii
        $s3 = "2.237-2.913v-.007z\",fill:t.value.contentColor},null)])])])}});iC.PRESENTED_IMAGE_SIMPLE=!0;const uM=" ascii
        $s4 = "=H?m.value[z]||A:!1,E=T||T===void 0&&R;return f(oG,{prefixCls:I,title:H?H(D):\"\",open:E,placement:b.v" ascii
        $s5 = "BREADCRUMB_SEPARATOR)),$o(C,{separator:h,key:x}))));const $={[r.value]:!0,[`${r.value}-rtl`]:a.value" ascii
        $s6 = "PopupContainer:J,prefixCls:Z}=e;return(G.filters||[]).length===0?f(Ir,{image:Ir.PRESENTED_IMAGE_SIMP" ascii
        $s7 = "rguments[0]!==void 0?arguments[0]:[],v;return p.forEach(y=>{y&&$c(y.type)&&y.type.__ANT_CARD_GRID&&(" ascii
        $s8 = "(()=>v.value===null&&a.value?Number.MAX_SAFE_INTEGER:v.value||0),m=q(!1),h=P(()=>`${e.prefixCls}-ite" ascii
        $s9 = ",margin:0},DX=()=>{},Yr=`RC_TREE_MOTION_${Math.random()}`,Hp={key:Yr},L4={key:Yr,level:0,index:0,pos" ascii
        $s10 = "tring\"||typeof H==\"number\"?H:void 0,N=_||!z?null:f(\"span\",{class:`${F}-status-text`},[z]),k=typeof H" ascii
        $s11 = "ze:`${l.value.width*.15+6}px`})),c=P(()=>{var m;return(m=e.strokeWidth)!==null&&m!==void 0?m:Math.ma" ascii
    condition:
        filesize < 2545472 and 12 of them
}
