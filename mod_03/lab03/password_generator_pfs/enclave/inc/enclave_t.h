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
int ecall_generate_and_save(uint32_t password_length, const char* filename);
int ecall_load_password(const char* filename, char* password, uint32_t password_capacity);

sgx_status_t SGX_CDECL sgx_oc_cpuidex(int cpuinfo[4], int leaf, int subleaf);
sgx_status_t SGX_CDECL sgx_thread_wait_untrusted_event_ocall(int* retval, const void* self);
sgx_status_t SGX_CDECL sgx_thread_set_untrusted_event_ocall(int* retval, const void* waiter);
sgx_status_t SGX_CDECL sgx_thread_setwait_untrusted_events_ocall(int* retval, const void* waiter, const void* self);
sgx_status_t SGX_CDECL sgx_thread_set_multiple_untrusted_events_ocall(int* retval, const void** waiters, size_t total);
sgx_status_t SGX_CDECL pthread_wait_timeout_ocall(int* retval, unsigned long long waiter, unsigned long long timeout);
sgx_status_t SGX_CDECL pthread_create_ocall(int* retval, unsigned long long self);
sgx_status_t SGX_CDECL pthread_wakeup_ocall(int* retval, unsigned long long waiter);
sgx_status_t SGX_CDECL u_sgxprotectedfs_check_if_file_exists(int8_t* retval, const char* filename);
sgx_status_t SGX_CDECL u_sgxprotectedfs_exclusive_file_map(uint8_t** retval, const char* filename, uint8_t read_only, int64_t* file_size, int32_t* error_code);
sgx_status_t SGX_CDECL u_sgxprotectedfs_file_remap(int32_t* retval, const char* filename, uint8_t** file_addr, int64_t old_size, int64_t new_size);
sgx_status_t SGX_CDECL u_sgxprotectedfs_file_unmap(int32_t* retval, uint8_t* file_addr, int64_t file_size);
sgx_status_t SGX_CDECL u_sgxprotectedfs_remove(int32_t* retval, const char* filename);
sgx_status_t SGX_CDECL u_sgxprotectedfs_fwrite_recovery_file(uint8_t* retval, uint8_t* fileaddress, const char* filename, uint64_t* recovery_list, uint64_t length);
sgx_status_t SGX_CDECL u_sgxprotectedfs_do_file_recovery(int32_t* retval, const char* filename, const char* recovery_filename);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif
