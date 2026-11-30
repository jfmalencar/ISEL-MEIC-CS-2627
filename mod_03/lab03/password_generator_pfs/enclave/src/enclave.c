/*
 * Institution  : Instituto Superior de Engenharia de Lisboa (ISEL)
 * Project      : Cybersecurity (Module 3 - Hardware Security): Lab 3
 * Authors      : Jessé Ferreira de Moura Alencar (A51745)
 *                Rodrigo Dos Ramos Pais Henriques Vitorino (A49448)
 * File         : enclave.c
 * Created      : 2026-11-09
 * Last modified: 2026-11-29
 * Description  : Trusted enclave code: password generation with sgx_read_rand()
 *                and protected storage with the Intel SGX Protected File System.
 */

#include <errno.h>               /* errno set by the Protected FS functions */
#include <string.h>              /* strlen(), memset(), memcpy() */
#include <stdint.h>
#include "sgx_trts.h"            /* sgx_read_rand() */
#include "sgx_tprotected_fs.h"   /* sgx_fopen_auto_key(), sgx_fread(), ... */

#include "enclave.h"
#include "enclave_t.h"           /* Generated ECALL/OCALL declarations. */


/* Characters that may appear in a generated password. */
static const char password_characters[] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%^&*(){}[]:<>?,./";

/* Internal function declarations. */
static int protected_fs_error( void );

/* Public ECALL declared in enclave.edl and called by the untrusted app. */
int ecall_generate_password(size_t len, char * buff, size_t buff_size)
{
    /* Validate the password length before using it in the application. */
    if ( len < PASSWORD_MIN_LENGTH ||
         len > PASSWORD_MAX_LENGTH ) {
        return EXIT_FAILURE;
    }

    /* Validate the buffer and its size. */
    if ( buff == NULL || buff_size < len + 1 ) {
        return EXIT_FAILURE;
    }

    /* Generate the password. */
    if ( generate_password( buff, len ) != 0 ) {
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;

}

/*
 * Function   : ecall_generate_and_save
 * Description: Public ECALL that generates a password and stores it in a
 *              protected file. The file is encrypted and authenticated by
 *              the Protected File System library with a key derived from
 *              the enclave's sealing key. The plaintext never leaves the
 *              enclave.
 * Inputs     : password_length - requested number of characters.
 *              filename - path of the protected file to create or overwrite.
 * Outputs    : Returns EXIT_SUCCESS, EXIT_FAILURE or the error code reported
 *              by the Protected File System library.
 */
int ecall_generate_and_save( uint32_t password_length, const char *filename )
{
    char password[PASSWORD_MAX_LENGTH + 1];
    SGX_FILE *file;
    size_t bytes_written;
    int error = EXIT_SUCCESS;

    /* Validate the password length and the filename. */
    if ( password_length < PASSWORD_MIN_LENGTH ||
         password_length > PASSWORD_MAX_LENGTH ||
         filename == NULL || filename[0] == '\0' ) {
        return EXIT_FAILURE;
    }

    /* Generate the password in enclave memory (same function as the
     * ecall_generate_password ECALL). */
    if ( generate_password( password, password_length ) != 0 ) {
        return EXIT_FAILURE;
    }

    /* Open (create or truncate) the protected file. */
    errno = 0;
    file = sgx_fopen_auto_key( filename, "w" );
    if ( file == NULL ) {
        memset( password, 0, sizeof(password) );
        return protected_fs_error();
    }

    /* Write the string and its terminating byte. */
    bytes_written = sgx_fwrite( password, 1, (size_t)password_length + 1, file );
    if ( bytes_written != (size_t)password_length + 1 ) {
        error = protected_fs_error();
    }

    /* sgx_fclose() flushes the encrypted data and its metadata to disk. */
    if ( sgx_fclose( file ) != 0 && error == EXIT_SUCCESS ) {
        error = protected_fs_error();
    }

    /* Do not leave an incomplete file behind. */
    if ( error != EXIT_SUCCESS ) {
        (void)sgx_remove( filename );
    }

    /* The plaintext password never leaves the enclave. */
    memset( password, 0, sizeof(password) );
    return error;
}

/*
 * Function   : ecall_load_password
 * Description: Public ECALL that reads a password from a protected file and
 *              returns it to the application.
 * Inputs     : filename - path of the protected file.
 *              password_capacity - size of the password buffer.
 * Outputs    : password - NUL-terminated recovered password.
 *              Returns EXIT_SUCCESS, EXIT_FAILURE or the error code reported
 *              by the Protected File System library.
 */
int ecall_load_password( const char *filename, char *password,
                         uint32_t password_capacity )
{
    /* One extra byte to detect files longer than the maximum password. */
    char plaintext[PASSWORD_MAX_LENGTH + 2];
    SGX_FILE *file;
    size_t bytes_read;
    int error = EXIT_SUCCESS;

    /* Validate the filename and the output buffer. */
    if ( filename == NULL || filename[0] == '\0' || password == NULL ) {
        return EXIT_FAILURE;
    }

    /* Open the protected file; this fails if its metadata was modified or
     * if it was created with a different key. */
    errno = 0;
    file = sgx_fopen_auto_key( filename, "r" );
    if ( file == NULL ) {
        return protected_fs_error();
    }

    /* Read the contents; the library decrypts and checks each block. */
    bytes_read = sgx_fread( plaintext, 1, sizeof(plaintext), file );
    if ( bytes_read < sizeof(plaintext) && sgx_ferror( file ) != 0 ) {
        error = protected_fs_error();
    }

    if ( sgx_fclose( file ) != 0 && error == EXIT_SUCCESS ) {
        error = protected_fs_error();
    }

    /* Check that the data is a NUL-terminated password of a valid length
     * that fits in the output buffer. */
    if ( error == EXIT_SUCCESS &&
         ( bytes_read < PASSWORD_MIN_LENGTH + 1 ||
           bytes_read > PASSWORD_MAX_LENGTH + 1 ||
           bytes_read > password_capacity ||
           plaintext[bytes_read - 1] != '\0' ||
           strlen( plaintext ) != bytes_read - 1 ) ) {
        error = EXIT_FAILURE;
    }

    if ( error == EXIT_SUCCESS ) {
        memcpy( password, plaintext, bytes_read );
    }

    memset( plaintext, 0, sizeof(plaintext) );
    return error;
}

/*
 * Function   : protected_fs_error
 * Description: Convert the error reported by the Protected File System
 *              library (stored in errno) into an ECALL return value.
 * Inputs     : None.
 * Outputs    : Returns errno, or EXIT_FAILURE if errno is not set.
 */
static int protected_fs_error( void )
{
    return ( errno != 0 ) ? errno : EXIT_FAILURE;
}

/*
 * Function   : generate_password
 * Description: Build a password by selecting characters at random,
 *              using the SGX trusted random number generator.
 * Inputs     : password_length - requested number of characters.
 * Outputs    : password - NUL-terminated string in the caller's buffer.
 *              The caller must provide password_length + 1 bytes.
 *              Returns 0 on success or -1 if random generation fails.
 */
int generate_password( char *password, size_t password_length )
{
    const size_t character_count = strlen( password_characters );
    /* Largest multiple of character_count that fits in a byte (0..255).
     * Bytes >= limit are rejected so every character is equally likely. */
    const unsigned int limit = 256u - (256u % (unsigned int)character_count);
    unsigned char random_byte;
    size_t index = 0;

    while ( index < password_length ) {
        if ( sgx_read_rand( &random_byte, sizeof(random_byte) ) != SGX_SUCCESS ) {
            memset( password, 0, password_length + 1 );  /* Leave no partial password. */
            return -1;
        }

        if ( random_byte >= limit ) {
            continue;  /* Discard to avoid modulo bias. */
        }

        password[index++] = password_characters[random_byte % character_count];
    }

    password[password_length] = '\0';
    return 0;
}
