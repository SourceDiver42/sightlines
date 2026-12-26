rule Sightlines_tlsh_1e64d533_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-1e64d533"
        date = "2026-12-07"
        campaign = "tlsh-1e64d533"
        family = ""
        hash = "647eabd4453de232aa40b55ff033d6f19778910b7e7069c51fdf63076fc77493"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-1e64d533.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "        \"\"\"DEPRECATED: Users should move to `get_connection_with_tls_context`" ascii
        $s1 = "            headers[\"Proxy-Authorization\"] = _basic_auth_str(username, password)" ascii
        $s2 = "        when subclassing the :class:`HTTPAdapter <requests.adapters.HTTPAdapter>`." ascii
        $s3 = "        raise InvalidSchema(\"Missing dependencies for SOCKS support.\")" ascii
        $s4 = "        \"\"\"Builds a :class:`Response <requests.Response>` object from a urllib3" ascii
        $s5 = "            host_params, pool_kwargs = self.build_connection_pool_key_attributes(" ascii
        $s6 = "    HTTPS urls by implementing the Transport Adapter interface. This class will" ascii
        $s7 = "        for all subclasses of HTTPAdapter using Requests>=2.32.2." ascii
        $s8 = "        return _urllib3_request_context(request, verify, cert, self.poolmanager)" ascii
        $s9 = "        :param pool_kwargs: Extra keyword arguments used to initialize the Pool Manager." ascii
        $s10 = "        :param proxy_kwargs: Extra keyword arguments used to configure the Proxy Manager." ascii
        $s11 = "        self.init_poolmanager(pool_connections, pool_maxsize, block=pool_block)" ascii
    condition:
        filesize < 1048576 and 12 of them
}
