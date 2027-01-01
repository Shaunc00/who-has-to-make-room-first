[IKE] initiating IKE_SA p1a6-fdb0b3ab[1] to 10.77.0.11
[ENC] generating IKE_SA_INIT request 0 [ SA KE No N(NATD_S_IP) N(NATD_D_IP) N(FRAG_SUP) N(HASH_ALG) N(REDIR_SUP) ]
[NET] sending packet: from 10.77.0.12[500] to 10.77.0.11[500] (296 bytes)
[NET] received packet: from 10.77.0.11[500] to 10.77.0.12[500] (349 bytes)
[ENC] parsed IKE_SA_INIT response 0 [ SA KE No N(NATD_S_IP) N(NATD_D_IP) CERTREQ N(FRAG_SUP) N(HASH_ALG) N(CHDLESS_SUP) N(MULT_AUTH) ]
[CFG] selected proposal: IKE:AES_GCM_16_256/PRF_HMAC_SHA2_384/ECP_384
[IKE] received 2 cert requests for an unknown ca
[IKE] sending cert request for "O=open-lab, CN=gateway-ca"
[IKE] authentication of 'peer.lab.invalid' (myself) with ML_DSA_65 successful
[IKE] sending end entity cert "O=open-lab, CN=peer.lab.invalid"
[IKE] sending issuer cert "O=open-lab, CN=new-inter"
[IKE] establishing CHILD_SA p1a6-fdb0b3ab{1}
[ENC] generating IKE_AUTH request 1 [ IDi CERT CERT N(INIT_CONTACT) CERTREQ IDr AUTH SA TSi TSr N(MOBIKE_SUP) N(ADD_4_ADDR) N(MULT_AUTH) N(EAP_ONLY) N(MSG_ID_SYN_SUP) ]
[ENC] splitting IKE message (14773 bytes) into 13 fragments
[ENC] generating IKE_AUTH request 1 [ EF(1/13) ]
[ENC] generating IKE_AUTH request 1 [ EF(2/13) ]
[ENC] generating IKE_AUTH request 1 [ EF(3/13) ]
[ENC] generating IKE_AUTH request 1 [ EF(4/13) ]
[ENC] generating IKE_AUTH request 1 [ EF(5/13) ]
[ENC] generating IKE_AUTH request 1 [ EF(6/13) ]
[ENC] generating IKE_AUTH request 1 [ EF(7/13) ]
[ENC] generating IKE_AUTH request 1 [ EF(8/13) ]
[ENC] generating IKE_AUTH request 1 [ EF(9/13) ]
[ENC] generating IKE_AUTH request 1 [ EF(10/13) ]
[ENC] generating IKE_AUTH request 1 [ EF(11/13) ]
[ENC] generating IKE_AUTH request 1 [ EF(12/13) ]
[ENC] generating IKE_AUTH request 1 [ EF(13/13) ]
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (533 bytes)
[NET] received packet: from 10.77.0.11[4500] to 10.77.0.12[4500] (764 bytes)
[ENC] parsed IKE_AUTH response 1 [ IDr CERT AUTH SA TSi TSr N(MOBIKE_SUP) N(ADD_4_ADDR) ]
[IKE] received end entity cert "O=open-lab, CN=gateway.lab.invalid"
[CFG]   using certificate "O=open-lab, CN=gateway.lab.invalid"
[CFG]   using trusted ca certificate "O=open-lab, CN=gateway-ca"
[CFG]   reached self-signed root ca with a path length of 0
[IKE] authentication of 'gateway.lab.invalid' with ECDSA_WITH_SHA256_DER successful
[IKE] peer supports MOBIKE
[IKE] IKE_SA p1a6-fdb0b3ab[1] established between 10.77.0.12[peer.lab.invalid]...10.77.0.11[gateway.lab.invalid]
[IKE] scheduling rekeying in 13816s
[IKE] maximum IKE_SA lifetime 15256s
[CFG] selected proposal: ESP:AES_GCM_16_256/NO_EXT_SEQ
[IKE] CHILD_SA p1a6-fdb0b3ab{1} established with SPIs c65da1bd_i c869c142_o and TS 10.77.2.1/32 === 10.77.1.1/32
initiate completed successfully
exit=0
