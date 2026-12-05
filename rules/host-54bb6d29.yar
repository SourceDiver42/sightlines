rule Sightlines_host_54bb6d29_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-54bb6d29"
        date = "2026-11-29"
        campaign = "host-54bb6d29"
        family = ""
        hash = "18276fc6d7ebe35030621589e7572e875f98a0b1283263a6eb02a2136c01d03e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-54bb6d29.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "/3wICv9iCQP/HAUC/wwJEP8bCxn/WU5c/4yHgP+qo5H/R0c6/1Q4Mv9aLS3/YTM2/2ozOf9jGB7/" ascii
        $s1 = "Uzst/0UqL/9HNTb/RTtF/2JMaP+CgmX/h2ZE/3YsLP9xPin/YSwX/zkAEf81GCD/OiYa/0UNLv9I" ascii
        $s2 = "AQz/NzIs/0A2OP9FPDr/Mycp/4uAav8uEA3/FgEX/ygjLf9sYVT/p4aE/7xTR/+ZGxH/mwUJ/5cc" ascii
        $s3 = "QhIe/zwaGv85Hhz/Kx0f/ywZHP9ALR7/NBsf/zckJP8mGiv/PTs1/3FSPv92MCv/dCgd/3cZDP+H" ascii
        $s4 = "Dv8cCg7/KRMS/y8WDf9RDRj/Uwkj/0oyQP9GTF//dG6b/5CQpv+hrWb/lWRB/4IeOv9zO1L/nIM4" ascii
        $s5 = "Nzb/d01L/zoVGP9tTlb/xaio/93Dv/+Xfn7/h3F2/6eTkP+umJT/n4SH/0gsLv++p6P/tqOc/1I3" ascii
        $s6 = "Av8YEhz/Iik6/1ZTaf+Uo6f/p72x/8OwoP+ehnf/bVlT/0gxSP9TQWD/iZp6/6KTYP9dLB//OxMN" ascii
        $s7 = "AgX/ZgID/2kCBf9nDxr/ZSMy/341O/91NCv/Vywl/z8jMP9GKTT/Si9A/1tRbf+LioD/mots/4FT" ascii
        $s8 = "/zgkI/9MLzD/WTk6/3BXWf9oUVT/YUhD/2RIQP9AJCD/QScq/1lAQP83Gx3/Z0hN/4Flav+fjIz/" ascii
        $s9 = "GRf/WjY4/0wyMf89JST/PSAh/1g6N/9UODP/QCIk/zkcIv8wFxn/W0ZC/2xVUf+AaGj/cFhd/z4n" ascii
        $s10 = "nf/wuXD/t0Mg/44hFf9yAwD/bwgB/3EHGf/HDTT/8z1p/8OXqv+9r7H/useV/6iLfP+Xdm3/il2G" ascii
        $s11 = "JQgR/2VEPP9eMSb/UQAA/5cpJf+KHBz/hgwQ/68WGf++KCv/ii0q/7NgX/+gU1P/kG1k/3dnWP9c" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1262592 and 12 of them
}
