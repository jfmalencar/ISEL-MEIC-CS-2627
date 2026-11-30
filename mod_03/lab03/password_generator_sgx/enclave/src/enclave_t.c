#include "enclave_t.h"

#include "sgx_trts.h" /* for sgx_ocalloc, sgx_is_outside_enclave */
#include "sgx_lfence.h" /* for sgx_lfence */

#include <errno.h>
#include <mbusafecrt.h> /* for memcpy_s etc */
#include <stdlib.h> /* for malloc/free etc */

#define CHECK_REF_POINTER(ptr, siz) do {	\
	if (!(ptr) || ! sgx_is_outside_enclave((ptr), (siz)))	\
		return SGX_ERROR_INVALID_PARAMETER;\
} while (0)

#define CHECK_UNIQUE_POINTER(ptr, siz) do {	\
	if ((ptr) && ! sgx_is_outside_enclave((ptr), (siz)))	\
		return SGX_ERROR_INVALID_PARAMETER;\
} while (0)

#define CHECK_ENCLAVE_POINTER(ptr, siz) do {	\
	if ((ptr) && ! sgx_is_within_enclave((ptr), (siz)))	\
		return SGX_ERROR_INVALID_PARAMETER;\
} while (0)

#define ADD_ASSIGN_OVERFLOW(a, b) (	\
	((a) += (b)) < (b)	\
)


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

static sgx_status_t SGX_CDECL sgx_ecall_generate_password(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_generate_password_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_generate_password_t* ms = SGX_CAST(ms_ecall_generate_password_t*, pms);
	ms_ecall_generate_password_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_generate_password_t), ms, sizeof(ms_ecall_generate_password_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	char* _tmp_buff = __in_ms.ms_buff;
	size_t _tmp_buff_size = __in_ms.ms_buff_size;
	size_t _len_buff = _tmp_buff_size;
	char* _in_buff = NULL;
	int _in_retval;

	CHECK_UNIQUE_POINTER(_tmp_buff, _len_buff);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_buff != NULL && _len_buff != 0) {
		if ( _len_buff % sizeof(*_tmp_buff) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		if ((_in_buff = (char*)malloc(_len_buff)) == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		memset((void*)_in_buff, 0, _len_buff);
	}
	_in_retval = ecall_generate_password(__in_ms.ms_len, _in_buff, _tmp_buff_size);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}
	if (_in_buff) {
		if (memcpy_verw_s(_tmp_buff, _len_buff, _in_buff, _len_buff)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}
	}

err:
	if (_in_buff) free(_in_buff);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_get_sealed_size(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_get_sealed_size_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_get_sealed_size_t* ms = SGX_CAST(ms_ecall_get_sealed_size_t*, pms);
	ms_ecall_get_sealed_size_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_get_sealed_size_t), ms, sizeof(ms_ecall_get_sealed_size_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	uint32_t _in_retval;


	_in_retval = ecall_get_sealed_size(__in_ms.ms_password_length);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}

err:
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_generate_and_seal(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_generate_and_seal_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_generate_and_seal_t* ms = SGX_CAST(ms_ecall_generate_and_seal_t*, pms);
	ms_ecall_generate_and_seal_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_generate_and_seal_t), ms, sizeof(ms_ecall_generate_and_seal_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	uint8_t* _tmp_sealed_data = __in_ms.ms_sealed_data;
	uint32_t _tmp_sealed_capacity = __in_ms.ms_sealed_capacity;
	size_t _len_sealed_data = _tmp_sealed_capacity;
	uint8_t* _in_sealed_data = NULL;
	int _in_retval;

	CHECK_UNIQUE_POINTER(_tmp_sealed_data, _len_sealed_data);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_sealed_data != NULL && _len_sealed_data != 0) {
		if ( _len_sealed_data % sizeof(*_tmp_sealed_data) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		if ((_in_sealed_data = (uint8_t*)malloc(_len_sealed_data)) == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		memset((void*)_in_sealed_data, 0, _len_sealed_data);
	}
	_in_retval = ecall_generate_and_seal(__in_ms.ms_password_length, _in_sealed_data, _tmp_sealed_capacity);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}
	if (_in_sealed_data) {
		if (memcpy_verw_s(_tmp_sealed_data, _len_sealed_data, _in_sealed_data, _len_sealed_data)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}
	}

err:
	if (_in_sealed_data) free(_in_sealed_data);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_unseal_password(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_unseal_password_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_unseal_password_t* ms = SGX_CAST(ms_ecall_unseal_password_t*, pms);
	ms_ecall_unseal_password_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_unseal_password_t), ms, sizeof(ms_ecall_unseal_password_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	const uint8_t* _tmp_sealed_data = __in_ms.ms_sealed_data;
	uint32_t _tmp_sealed_size = __in_ms.ms_sealed_size;
	size_t _len_sealed_data = _tmp_sealed_size;
	uint8_t* _in_sealed_data = NULL;
	char* _tmp_password = __in_ms.ms_password;
	uint32_t _tmp_password_capacity = __in_ms.ms_password_capacity;
	size_t _len_password = _tmp_password_capacity;
	char* _in_password = NULL;
	int _in_retval;

	CHECK_UNIQUE_POINTER(_tmp_sealed_data, _len_sealed_data);
	CHECK_UNIQUE_POINTER(_tmp_password, _len_password);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_sealed_data != NULL && _len_sealed_data != 0) {
		if ( _len_sealed_data % sizeof(*_tmp_sealed_data) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_sealed_data = (uint8_t*)malloc(_len_sealed_data);
		if (_in_sealed_data == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_sealed_data, _len_sealed_data, _tmp_sealed_data, _len_sealed_data)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_password != NULL && _len_password != 0) {
		if ( _len_password % sizeof(*_tmp_password) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		if ((_in_password = (char*)malloc(_len_password)) == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		memset((void*)_in_password, 0, _len_password);
	}
	_in_retval = ecall_unseal_password((const uint8_t*)_in_sealed_data, _tmp_sealed_size, _in_password, _tmp_password_capacity);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}
	if (_in_password) {
		if (memcpy_verw_s(_tmp_password, _len_password, _in_password, _len_password)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}
	}

err:
	if (_in_sealed_data) free(_in_sealed_data);
	if (_in_password) free(_in_password);
	return status;
}

SGX_EXTERNC const struct {
	size_t nr_ecall;
	struct {void* ecall_addr; uint8_t is_priv; uint8_t is_switchless;} ecall_table[4];
} g_ecall_table = {
	4,
	{
		{(void*)(uintptr_t)sgx_ecall_generate_password, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_get_sealed_size, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_generate_and_seal, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_unseal_password, 0, 0},
	}
};

SGX_EXTERNC const struct {
	size_t nr_ocall;
} g_dyn_entry_table = {
	0,
};


