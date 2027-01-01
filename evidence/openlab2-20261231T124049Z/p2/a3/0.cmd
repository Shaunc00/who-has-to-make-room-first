[IKE] initiating IKE_SA p2a3-667fe13d[1] to 10.77.0.11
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
[IKE] establishing CHILD_SA p2a3-667fe13d{1}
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
[IKE] retransmit 1 of request with message ID 1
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
[IKE] retransmit 2 of request with message ID 1
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from initiate failed: establishing CHILD_SA 'p2a3-667fe13d' failed
10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (1248 bytes)
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (533 bytes)
[IKE] retransmit 3 of request with message ID 1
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
[IKE] retransmit 4 of request with message ID 1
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
[IKE] retransmit 5 of request with message ID 1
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
[IKE] giving up after 5 retransmits
[IKE] establishing IKE_SA failed, peer not responding
exit=1
