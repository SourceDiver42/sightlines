rule Sightlines_tlsh_b937642d_gafgyt
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-b937642d"
        date = "2026-12-25"
        campaign = "tlsh-b937642d"
        family = "gafgyt"
        hash = "1dda45449081648df81e5fcbe6c4e05afd4a36c23460046fa4adbed490e5132c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-b937642d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "lXfYC7TFaCq5Hv982wuIiKcHlgFA0jEsW2OFQStO7x6zN9dBgayyWgvbk0L3lZClzJCmFG3GVNDFc2iTHNYy7gss8dHboBdeKE1V" ascii
        $s1 = "cblH1AxrVyiqokw2RYFvd4cd1QxyaHawwP6go9feBeHdlvMRDLbEbty3Py8yVT3UTjy3ZKONXmMNvURTUZTkeH37XT9H5JwH0vKB" ascii
        $s2 = "1Yw2rSYkTwcTvx6OltSIlahFg92uCRbLM8amh8GaGGGRw56iNUTGLgi395vj9ZVVeP01k7Tvq3NRvxo########!!!!!!!!!!!!!" ascii
        $s3 = "[1;95mDevice Connected: %s | Port: %s | Arch: %s" ascii
        $s4 = "dayzddos.co runs you if you read this lol then you tcp dumped it because it hit you and you need to " ascii
        $s5 = "y8rtyutvybt978b5tybvmx0e8ytnv58ytr57yrn56745t4twev4vt4te45yn57ne46e456be467mt6ur567d5r6e5n65nyur567n" ascii
        $s6 = "n55sner6rnut7nnt7yrt7r6nftynr567tfynxyummimiugdrnyb" ascii
        $s7 = "__stdio_mutex_initializer.3862" ascii
        $s8 = "/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A" ascii
        $s9 = "/x99/x21/x8r/x58/x99/x21/x8r/x58/x99/x21/x8r/x58/x99/x21/x8r/x58" ascii
        $s10 = "_pthread_cleanup_pop_restore" ascii
        $s11 = "_pthread_cleanup_push_defer" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 8 of them
}
