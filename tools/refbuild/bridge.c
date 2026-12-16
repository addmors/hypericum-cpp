#include "streebog.h"
#include "adrs.h"
#include "wotsc.h"
#include "hash.h"
int ref_wots(const unsigned char *sk, const unsigned char *seed, const unsigned char *msg, unsigned char *pk, unsigned char *sig, unsigned char *recovered, unsigned char *elements)
{
    hash_algo_t h = hash_algo_new_gost256();
    hypericum_adrs_t *a = hypericum_adrs_create();
    int result = hypericum_generate_wots_sk(h, sk, seed, a, elements);
    result |= hypericum_generate_wots_pk(h, sk, seed, a, pk);
    result |= hypericum_sign_wots(h, msg, sk, seed, a, sig);
    result |= hypericum_generate_wots_pk_from_sig(h, sig, msg, seed, a, recovered);
    hypericum_adrs_destroy(a);
    hash_algo_free(h);
    return result;
}
void ref_address(unsigned type, unsigned chain, unsigned step, unsigned char *out)
{
    hypericum_adrs_t *a = hypericum_adrs_create();
    hypericum_adrs_set_type(a, (enum address_type)type);
    hypericum_adrs_set_wots_hash_chain_address(a, chain);
    hypericum_adrs_set_wots_hash_hash_address(a, step);
    hypericum_adrs_get_bytes(a, out);
    hypericum_adrs_destroy(a);
}
void ref_hashes(const unsigned char *sk, const unsigned char *seed, const unsigned char *msg, const unsigned char *elements, unsigned char *out)
{
    hash_algo_t h = hash_algo_new_gost256();
    hypericum_adrs_t *a = hypericum_adrs_create();
    unsigned char salt[4] = {0, 1, 2, 3};
    hypericum_adrs_set_type(a, address_wots_hash);
    hypericum_adrs_set_wots_hash_chain_address(a, 7);
    hypericum_adrs_set_wots_hash_hash_address(a, 13);
    hypericum_f(h, seed, a, msg, out);
    hypericum_adrs_set_type(a, address_keygen_wots);
    hypericum_prf(h, sk, seed, a, out + 32);
    hypericum_adrs_set_type(a, address_wots_pk);
    hypericum_thl(h, seed, a, elements, out + 64);
    hypericum_adrs_set_type(a, address_sign_msg_wots);
    hypericum_h_select(h, seed, a, salt, msg, out + 96);
    hypericum_adrs_destroy(a);
    hash_algo_free(h);
}
