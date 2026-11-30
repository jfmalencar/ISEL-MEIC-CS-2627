#include "enclave_u.h"
#include <errno.h>

typedef struct ms_ecall_generate_password_t {
	int ms_retval;
	size_t ms_len;
	char* ms_buff;
	size_t ms_buff_size;
} ms_ecall_generate_password_t;

typedef struct ms_ecall_get_sealed_size_t {
	uint32_t ms_retval;
	uint32_t ms_password_length;
} ms_ecall_get_sealed_size_t;

typedef struct ms_ecall_generate_and_seal_t {
	int ms_retval;
	uint32_t ms_password_length;
	uint8_t* ms_sealed_data;
	uint32_t ms_sealed_capacity;
} ms_ecall_generate_and_seal_t;

typedef struct ms_ecall_unseal_password_t {
	int ms_retval;
	const uint8_t* ms_sealed_data;
	uint32_t ms_sealed_size;
	char* ms_password;
	uint32_t ms_password_capacity;
} ms_ecall_unseal_password_t;

static const struct {
	size_t nr_ocall;
	void * table[1];
} ocall_table_enclave = {
	0,
	{ NULL },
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

sgx_status_t ecall_get_sealed_size(sgx_enclave_id_t eid, uint32_t* retval, uint32_t password_length)
{
	sgx_status_t status;
	ms_ecall_get_sealed_size_t ms;
	ms.ms_password_length = password_length;
	status = sgx_ecall(eid, 1, &ocall_table_enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_generate_and_seal(sgx_enclave_id_t eid, int* retval, uint32_t password_length, uint8_t* sealed_data, uint32_t sealed_capacity)
{
	sgx_status_t status;
	ms_ecall_generate_and_seal_t ms;
	ms.ms_password_length = password_length;
	ms.ms_sealed_data = sealed_data;
	ms.ms_sealed_capacity = sealed_capacity;
	status = sgx_ecall(eid, 2, &ocall_table_enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_unseal_password(sgx_enclave_id_t eid, int* retval, const uint8_t* sealed_data, uint32_t sealed_size, char* password, uint32_t password_capacity)
{
	sgx_status_t status;
	ms_ecall_unseal_password_t ms;
	ms.ms_sealed_data = sealed_data;
	ms.ms_sealed_size = sealed_size;
	ms.ms_password = password;
	ms.ms_password_capacity = password_capacity;
	status = sgx_ecall(eid, 3, &ocall_table_enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

