#include "enclave_u.h"
#include <errno.h>

typedef struct ms_ecall_generate_password_t {
	int ms_retval;
	size_t ms_len;
	char* ms_buff;
	size_t ms_buff_size;
} ms_ecall_generate_password_t;

typedef struct ms_ecall_generate_and_save_t {
	int ms_retval;
	uint32_t ms_password_length;
	const char* ms_filename;
	size_t ms_filename_len;
} ms_ecall_generate_and_save_t;

typedef struct ms_ecall_load_password_t {
	int ms_retval;
	const char* ms_filename;
	size_t ms_filename_len;
	char* ms_password;
	uint32_t ms_password_capacity;
} ms_ecall_load_password_t;

typedef struct ms_sgx_oc_cpuidex_t {
	int* ms_cpuinfo;
	int ms_leaf;
	int ms_subleaf;
} ms_sgx_oc_cpuidex_t;

typedef struct ms_sgx_thread_wait_untrusted_event_ocall_t {
	int ms_retval;
	const void* ms_self;
} ms_sgx_thread_wait_untrusted_event_ocall_t;

typedef struct ms_sgx_thread_set_untrusted_event_ocall_t {
	int ms_retval;
	const void* ms_waiter;
} ms_sgx_thread_set_untrusted_event_ocall_t;

typedef struct ms_sgx_thread_setwait_untrusted_events_ocall_t {
	int ms_retval;
	const void* ms_waiter;
	const void* ms_self;
} ms_sgx_thread_setwait_untrusted_events_ocall_t;

typedef struct ms_sgx_thread_set_multiple_untrusted_events_ocall_t {
	int ms_retval;
	const void** ms_waiters;
	size_t ms_total;
} ms_sgx_thread_set_multiple_untrusted_events_ocall_t;

typedef struct ms_pthread_wait_timeout_ocall_t {
	int ms_retval;
	unsigned long long ms_waiter;
	unsigned long long ms_timeout;
} ms_pthread_wait_timeout_ocall_t;

typedef struct ms_pthread_create_ocall_t {
	int ms_retval;
	unsigned long long ms_self;
} ms_pthread_create_ocall_t;

typedef struct ms_pthread_wakeup_ocall_t {
	int ms_retval;
	unsigned long long ms_waiter;
} ms_pthread_wakeup_ocall_t;

typedef struct ms_u_sgxprotectedfs_check_if_file_exists_t {
	int8_t ms_retval;
	const char* ms_filename;
} ms_u_sgxprotectedfs_check_if_file_exists_t;

typedef struct ms_u_sgxprotectedfs_exclusive_file_map_t {
	uint8_t* ms_retval;
	const char* ms_filename;
	uint8_t ms_read_only;
	int64_t* ms_file_size;
	int32_t* ms_error_code;
} ms_u_sgxprotectedfs_exclusive_file_map_t;

typedef struct ms_u_sgxprotectedfs_file_remap_t {
	int32_t ms_retval;
	const char* ms_filename;
	uint8_t** ms_file_addr;
	int64_t ms_old_size;
	int64_t ms_new_size;
} ms_u_sgxprotectedfs_file_remap_t;

typedef struct ms_u_sgxprotectedfs_file_unmap_t {
	int32_t ms_retval;
	uint8_t* ms_file_addr;
	int64_t ms_file_size;
} ms_u_sgxprotectedfs_file_unmap_t;

typedef struct ms_u_sgxprotectedfs_remove_t {
	int32_t ms_retval;
	const char* ms_filename;
} ms_u_sgxprotectedfs_remove_t;

typedef struct ms_u_sgxprotectedfs_fwrite_recovery_file_t {
	uint8_t ms_retval;
	uint8_t* ms_fileaddress;
	const char* ms_filename;
	uint64_t* ms_recovery_list;
	uint64_t ms_length;
} ms_u_sgxprotectedfs_fwrite_recovery_file_t;

typedef struct ms_u_sgxprotectedfs_do_file_recovery_t {
	int32_t ms_retval;
	const char* ms_filename;
	const char* ms_recovery_filename;
} ms_u_sgxprotectedfs_do_file_recovery_t;

static sgx_status_t SGX_CDECL enclave_sgx_oc_cpuidex(void* pms)
{
	ms_sgx_oc_cpuidex_t* ms = SGX_CAST(ms_sgx_oc_cpuidex_t*, pms);
	sgx_oc_cpuidex(ms->ms_cpuinfo, ms->ms_leaf, ms->ms_subleaf);

	return SGX_SUCCESS;
}

static sgx_status_t SGX_CDECL enclave_sgx_thread_wait_untrusted_event_ocall(void* pms)
{
	ms_sgx_thread_wait_untrusted_event_ocall_t* ms = SGX_CAST(ms_sgx_thread_wait_untrusted_event_ocall_t*, pms);
	ms->ms_retval = sgx_thread_wait_untrusted_event_ocall(ms->ms_self);

	return SGX_SUCCESS;
}

static sgx_status_t SGX_CDECL enclave_sgx_thread_set_untrusted_event_ocall(void* pms)
{
	ms_sgx_thread_set_untrusted_event_ocall_t* ms = SGX_CAST(ms_sgx_thread_set_untrusted_event_ocall_t*, pms);
	ms->ms_retval = sgx_thread_set_untrusted_event_ocall(ms->ms_waiter);

	return SGX_SUCCESS;
}

static sgx_status_t SGX_CDECL enclave_sgx_thread_setwait_untrusted_events_ocall(void* pms)
{
	ms_sgx_thread_setwait_untrusted_events_ocall_t* ms = SGX_CAST(ms_sgx_thread_setwait_untrusted_events_ocall_t*, pms);
	ms->ms_retval = sgx_thread_setwait_untrusted_events_ocall(ms->ms_waiter, ms->ms_self);

	return SGX_SUCCESS;
}

static sgx_status_t SGX_CDECL enclave_sgx_thread_set_multiple_untrusted_events_ocall(void* pms)
{
	ms_sgx_thread_set_multiple_untrusted_events_ocall_t* ms = SGX_CAST(ms_sgx_thread_set_multiple_untrusted_events_ocall_t*, pms);
	ms->ms_retval = sgx_thread_set_multiple_untrusted_events_ocall(ms->ms_waiters, ms->ms_total);

	return SGX_SUCCESS;
}

static sgx_status_t SGX_CDECL enclave_pthread_wait_timeout_ocall(void* pms)
{
	ms_pthread_wait_timeout_ocall_t* ms = SGX_CAST(ms_pthread_wait_timeout_ocall_t*, pms);
	ms->ms_retval = pthread_wait_timeout_ocall(ms->ms_waiter, ms->ms_timeout);

	return SGX_SUCCESS;
}

static sgx_status_t SGX_CDECL enclave_pthread_create_ocall(void* pms)
{
	ms_pthread_create_ocall_t* ms = SGX_CAST(ms_pthread_create_ocall_t*, pms);
	ms->ms_retval = pthread_create_ocall(ms->ms_self);

	return SGX_SUCCESS;
}

static sgx_status_t SGX_CDECL enclave_pthread_wakeup_ocall(void* pms)
{
	ms_pthread_wakeup_ocall_t* ms = SGX_CAST(ms_pthread_wakeup_ocall_t*, pms);
	ms->ms_retval = pthread_wakeup_ocall(ms->ms_waiter);

	return SGX_SUCCESS;
}

static sgx_status_t SGX_CDECL enclave_u_sgxprotectedfs_check_if_file_exists(void* pms)
{
	ms_u_sgxprotectedfs_check_if_file_exists_t* ms = SGX_CAST(ms_u_sgxprotectedfs_check_if_file_exists_t*, pms);
	ms->ms_retval = u_sgxprotectedfs_check_if_file_exists(ms->ms_filename);

	return SGX_SUCCESS;
}

static sgx_status_t SGX_CDECL enclave_u_sgxprotectedfs_exclusive_file_map(void* pms)
{
	ms_u_sgxprotectedfs_exclusive_file_map_t* ms = SGX_CAST(ms_u_sgxprotectedfs_exclusive_file_map_t*, pms);
	ms->ms_retval = u_sgxprotectedfs_exclusive_file_map(ms->ms_filename, ms->ms_read_only, ms->ms_file_size, ms->ms_error_code);

	return SGX_SUCCESS;
}

static sgx_status_t SGX_CDECL enclave_u_sgxprotectedfs_file_remap(void* pms)
{
	ms_u_sgxprotectedfs_file_remap_t* ms = SGX_CAST(ms_u_sgxprotectedfs_file_remap_t*, pms);
	ms->ms_retval = u_sgxprotectedfs_file_remap(ms->ms_filename, ms->ms_file_addr, ms->ms_old_size, ms->ms_new_size);

	return SGX_SUCCESS;
}

static sgx_status_t SGX_CDECL enclave_u_sgxprotectedfs_file_unmap(void* pms)
{
	ms_u_sgxprotectedfs_file_unmap_t* ms = SGX_CAST(ms_u_sgxprotectedfs_file_unmap_t*, pms);
	ms->ms_retval = u_sgxprotectedfs_file_unmap(ms->ms_file_addr, ms->ms_file_size);

	return SGX_SUCCESS;
}

static sgx_status_t SGX_CDECL enclave_u_sgxprotectedfs_remove(void* pms)
{
	ms_u_sgxprotectedfs_remove_t* ms = SGX_CAST(ms_u_sgxprotectedfs_remove_t*, pms);
	ms->ms_retval = u_sgxprotectedfs_remove(ms->ms_filename);

	return SGX_SUCCESS;
}

static sgx_status_t SGX_CDECL enclave_u_sgxprotectedfs_fwrite_recovery_file(void* pms)
{
	ms_u_sgxprotectedfs_fwrite_recovery_file_t* ms = SGX_CAST(ms_u_sgxprotectedfs_fwrite_recovery_file_t*, pms);
	ms->ms_retval = u_sgxprotectedfs_fwrite_recovery_file(ms->ms_fileaddress, ms->ms_filename, ms->ms_recovery_list, ms->ms_length);

	return SGX_SUCCESS;
}

static sgx_status_t SGX_CDECL enclave_u_sgxprotectedfs_do_file_recovery(void* pms)
{
	ms_u_sgxprotectedfs_do_file_recovery_t* ms = SGX_CAST(ms_u_sgxprotectedfs_do_file_recovery_t*, pms);
	ms->ms_retval = u_sgxprotectedfs_do_file_recovery(ms->ms_filename, ms->ms_recovery_filename);

	return SGX_SUCCESS;
}

static const struct {
	size_t nr_ocall;
	void * table[15];
} ocall_table_enclave = {
	15,
	{
		(void*)enclave_sgx_oc_cpuidex,
		(void*)enclave_sgx_thread_wait_untrusted_event_ocall,
		(void*)enclave_sgx_thread_set_untrusted_event_ocall,
		(void*)enclave_sgx_thread_setwait_untrusted_events_ocall,
		(void*)enclave_sgx_thread_set_multiple_untrusted_events_ocall,
		(void*)enclave_pthread_wait_timeout_ocall,
		(void*)enclave_pthread_create_ocall,
		(void*)enclave_pthread_wakeup_ocall,
		(void*)enclave_u_sgxprotectedfs_check_if_file_exists,
		(void*)enclave_u_sgxprotectedfs_exclusive_file_map,
		(void*)enclave_u_sgxprotectedfs_file_remap,
		(void*)enclave_u_sgxprotectedfs_file_unmap,
		(void*)enclave_u_sgxprotectedfs_remove,
		(void*)enclave_u_sgxprotectedfs_fwrite_recovery_file,
		(void*)enclave_u_sgxprotectedfs_do_file_recovery,
	}
};
sgx_status_t ecall_generate_password(sgx_enclave_id_t eid, int* retval, size_t len, char* buff, size_t buff_size)
{
	sgx_status_t status;
	ms_ecall_generate_password_t ms;
	ms.ms_len = len;
	ms.ms_buff = buff;
	ms.ms_buff_size = buff_size;
	status = sgx_ecall(eid, 0, &ocall_table_enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_generate_and_save(sgx_enclave_id_t eid, int* retval, uint32_t password_length, const char* filename)
{
	sgx_status_t status;
	ms_ecall_generate_and_save_t ms;
	ms.ms_password_length = password_length;
	ms.ms_filename = filename;
	ms.ms_filename_len = filename ? strlen(filename) + 1 : 0;
	status = sgx_ecall(eid, 1, &ocall_table_enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_load_password(sgx_enclave_id_t eid, int* retval, const char* filename, char* password, uint32_t password_capacity)
{
	sgx_status_t status;
	ms_ecall_load_password_t ms;
	ms.ms_filename = filename;
	ms.ms_filename_len = filename ? strlen(filename) + 1 : 0;
	ms.ms_password = password;
	ms.ms_password_capacity = password_capacity;
	status = sgx_ecall(eid, 2, &ocall_table_enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

