rule Sightlines_tlsh_66596e42_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-66596e42"
        date = "2026-12-25"
        campaign = "tlsh-66596e42"
        family = "mirai"
        hash = "03e479b83d14a07a09ce188c1a18fa12ecc62577fe022e41ea69da05facfc168"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-66596e42.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "lXfYC7TFaCq5Hv982wuIiKcHlgFA0jEsW2OFQStO7x6zN9dBgayyWgvbk0L3lZClzJCmFG3GVNDFc2iTHNYy7gss8dHboBdeKE1V" ascii
        $s1 = "cblH1AxrVyiqokw2RYFvd4cd1QxyaHawwP6go9feBeHdlvMRDLbEbty3Py8yVT3UTjy3ZKONXmMNvURTUZTkeH37XT9H5JwH0vKB" ascii
        $s2 = "1Yw2rSYkTwcTvx6OltSIlahFg92uCRbLM8amh8GaGGGRw56iNUTGLgi395vj9ZVVeP01k7Tvq3NRvxo########!!!!!!!!!!!!!" ascii
        $s3 = "dayzddos.co runs you if you read this lol then you tcp dumped it because it hit you and you need to " ascii
        $s4 = "__stdio_mutex_initializer.3833" ascii
        $s5 = "_pthread_cleanup_pop_restore" ascii
        $s6 = "_pthread_cleanup_push_defer" ascii
        $s7 = "__pthread_initialize_minimal" ascii
        $s8 = "__GI___C_ctype_tolower_data" ascii
        $s9 = "__GI___C_ctype_toupper_data" ascii
        $s10 = "been_there_done_that.2792" ascii
        $s11 = "__pthread_mutex_trylock" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
