#ifndef ENCLAVE_U_H__
#define ENCLAVE_U_H__

#include <stdint.h>
#include <wchar.h>
#include <stddef.h>
#include <string.h>
#include "sgx_edger8r.h" /* for sgx_status_t etc. */


#include <stdlib.h> /* for size_t */

#define SGX_CAST(type, item) ((type)(item))

#ifdef __cplusplus
extern "C" {
#endif


sgx_status_t ecall_generate_password(sgx_enclave_id_t eid, int* retval, size_t len, char* buff, size_t buff_size);
sgx_status_t ecall_get_sealed_size(sgx_enclave_id_t eid, uint32_t* retval, uint32_t password_length);
sgx_status_t ecall_generate_and_seal(sgx_enclave_id_t eid, int* retval, uint32_t password_length, uint8_t* sealed_data, uint32_t sealed_capacity);
sgx_status_t ecall_unseal_password(sgx_enclave_id_t eid, int* retval, const uint8_t* sealed_data, uint32_t sealed_size, char* password, uint32_t password_capacity);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif
