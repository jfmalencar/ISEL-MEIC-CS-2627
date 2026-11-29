#ifndef ENCLAVE_T_H__
#define ENCLAVE_T_H__

#include <stdint.h>
#include <wchar.h>
#include <stddef.h>
#include "sgx_edger8r.h" /* for sgx_ocall etc. */


#include <stdlib.h> /* for size_t */

#define SGX_CAST(type, item) ((type)(item))

#ifdef __cplusplus
extern "C" {
#endif

int ecall_generate_password(size_t len, char* buff, size_t buff_size);
uint32_t ecall_get_sealed_size(uint32_t password_length);
int ecall_generate_and_seal(uint32_t password_length, uint8_t* sealed_data, uint32_t sealed_capacity);
int ecall_unseal_password(const uint8_t* sealed_data, uint32_t sealed_size, char* password, uint32_t password_capacity);


#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif
