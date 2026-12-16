#include <stdio.h>
#include <stddef.h>
void streebog_digest_f(const unsigned char*,size_t,unsigned char*,unsigned);
int main(void) {
    const unsigned char message[]="012345678901234567890123456789012345678901234567890123456789012";
    unsigned char digest[64];
    unsigned bits,i;
    for(bits=256;bits<=512;bits+=256) {
        streebog_digest_f(message,sizeof(message)-1,digest,bits);
        printf("Streebog-%u: ",bits);
        for(i=0;i<bits/8;++i) printf("%02x",digest[i]);
        puts("");
    }
    return 0;
}
