#include "sign.h"
#include "xmssmt.h"
#include "fors.h"
#include "drbg.h"
#include <string.h>
// Test-only deterministic RNG injection: supply the three key seeds verbatim.
// Signing itself uses no RNG in this reference. Not a production RNG.
static unsigned char key_material[96];
static size_t key_offset=96;
int randombytes(const hash_algo_t algo,unsigned char* out,size_t length) {
    (void)algo;
    if (length>sizeof(key_material)-key_offset) return 1;
    memcpy(out,key_material+key_offset,length); key_offset+=length; return 0;
}
int ref_keypair_seeds(const unsigned char* seeds,unsigned char* sk,unsigned char* pk) {
    memcpy(key_material,seeds,96); key_offset=0;
    return hypericum_generate_keys(sk,pk);
}
int ref_full_sign(const unsigned char* sk,const unsigned char* msg,size_t length,unsigned char* sig) {
    return hypericum_sign(sk,msg,length,sig);
}
int ref_full_verify(const unsigned char* pk,const unsigned char* sig,const unsigned char* msg,size_t length) {
    return hypericum_verify(pk,sig,msg,length);
}
void ref_full_address(unsigned type,unsigned layer,unsigned long long tree,unsigned keypair,unsigned first,unsigned second,unsigned char* out) {
    hypericum_adrs_t* a=hypericum_adrs_create();
    hypericum_adrs_set_layer_address(a,layer); hypericum_adrs_set_tree_address(a,tree);
    hypericum_adrs_set_keypair_address(a,keypair); hypericum_adrs_set_type(a,(enum address_type)type);
    hypericum_adrs_set_wots_hash_chain_address(a,first); hypericum_adrs_set_wots_hash_hash_address(a,second);
    hypericum_adrs_get_bytes(a,out); hypericum_adrs_destroy(a);
}
