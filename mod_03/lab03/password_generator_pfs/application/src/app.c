/*
 * Institution  : Instituto Superior de Engenharia de Lisboa (ISEL)
 * Project      : Cybersecurity (Module 3 - Hardware Security): Lab 3
 * Authors      : Jessé Ferreira de Moura Alencar (A51745)
 *                Rodrigo Dos Ramos Pais Henriques Vitorino (A49448)
 * File         : app.c
 * Created      : 2026-11-09
 * Last modified: 2026-11-29
 * Description  : Untrusted application: arguments, enclave lifecycle and
 *                output (Protected File System version).
 */

#include <getopt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sgx_urts.h>
#include "sgx_utils.h"
#include "enclave_u.h"

#include "app.h"


/* Internal function declarations. */
static void show_help( const char *program_name );
static int parse_password_length( const char *text, long *length );
static int generate_and_show( sgx_enclave_id_t enclave_id, uint32_t password_length );
static int generate_and_save( sgx_enclave_id_t enclave_id, uint32_t password_length,
                              const char *output_file );
static int load_and_show( sgx_enclave_id_t enclave_id, const char *input_file );
static void print_enclave_error( int error );

/*
 * Function   : main
 * Description: Process the command line, create the enclave and generate,
 *              save or load a password.
 * Inputs     : argc - number of command-line arguments.
 *              argv - array containing the arguments.
 * Outputs    : Returns EXIT_SUCCESS or EXIT_FAILURE.
 */
int main( int argc, char *argv[] )
{
    long password_length = PASSWORD_DEFAULT_LENGTH;
    int option;
    int generate_requested = 0;
    int length_specified = 0;
    const char *output_file = NULL;
    const char *input_file = NULL;

    sgx_enclave_id_t enclave_id = 0;
    sgx_status_t sgx_status;
    int exit_status;

    /* Read the command-line options. */
    opterr = 0;
    while ( (option = getopt( argc, argv, ":ghl:o:i:" )) != -1 ) {
        switch ( option ) {
            case 'g':
                generate_requested = 1;
                break;
            case 'h':
                show_help( argv[0] );
                return EXIT_SUCCESS;
            case 'l':
                length_specified = 1;
                if ( parse_password_length( optarg, &password_length ) != 0 ) {
                    fprintf( stderr, "Invalid password length.\n" );
                    return EXIT_FAILURE;
                }
                break;
            case 'o':
                output_file = optarg;
                break;
            case 'i':
                input_file = optarg;
                break;
            case ':':
                fprintf( stderr, "Option -%c requires an argument.\n", optopt );
                return EXIT_FAILURE;
            default:
                fprintf( stderr, "Unknown option. Use -h for help.\n" );
                return EXIT_FAILURE;
        }
    }

    /* Select one operation (-g or -i) and reject incompatible options. */
    if ( optind != argc || generate_requested == (input_file != NULL) ||
         (input_file != NULL && (output_file != NULL || length_specified)) ||
         (output_file != NULL && output_file[0] == '\0') ||
         (input_file != NULL && input_file[0] == '\0') ) {
        fprintf( stderr, "Invalid option combination. Use -h for help.\n" );
        return EXIT_FAILURE;
    }

    /* Validate the password length before creating the enclave. */
    if ( generate_requested &&
         (password_length < PASSWORD_MIN_LENGTH ||
          password_length > PASSWORD_MAX_LENGTH) ) {
        fprintf( stderr, "Invalid password length (use %d to %d).\n",
                 PASSWORD_MIN_LENGTH, PASSWORD_MAX_LENGTH );
        return EXIT_FAILURE;
    }

    sgx_status = sgx_create_enclave( ENCLAVE_FILENAME, SGX_DEBUG_FLAG, NULL, NULL, &enclave_id, NULL );
    if ( sgx_status != SGX_SUCCESS ) {
        fprintf( stderr, "Enclave creation failed.\n" );
        print_sgx_error( sgx_status );
        return EXIT_FAILURE;
    }

    if ( input_file != NULL ) {
        exit_status = load_and_show( enclave_id, input_file );
    } else if ( output_file != NULL ) {
        exit_status = generate_and_save( enclave_id, (uint32_t)password_length, output_file );
    } else {
        exit_status = generate_and_show( enclave_id, (uint32_t)password_length );
    }

    /* Release enclave resources even when an operation failed. */
    sgx_status = sgx_destroy_enclave( enclave_id );
    if ( sgx_status != SGX_SUCCESS ) {
        fprintf( stderr, "Enclave destruction failed.\n" );
        print_sgx_error( sgx_status );
        exit_status = EXIT_FAILURE;
    }

    return exit_status;
}

/*
 * Function   : generate_and_show
 * Description: Generate a password inside the enclave and display it
 *              (original Lab 2 behaviour, used when -o is not given).
 * Inputs     : enclave_id - identifier of the loaded enclave.
 *              password_length - requested number of characters.
 * Outputs    : Returns EXIT_SUCCESS or EXIT_FAILURE.
 */
static int generate_and_show( sgx_enclave_id_t enclave_id, uint32_t password_length )
{
    char password[PASSWORD_MAX_LENGTH + 1];
    sgx_status_t sgx_status;
    int ecall_return = EXIT_FAILURE;
    int exit_status = EXIT_FAILURE;

    /*
     * ECALL results are separate:
     *   sgx_status   - whether the SDK could invoke the enclave function;
     *   ecall_return - the int returned by the function inside the enclave.
     */
    sgx_status = ecall_generate_password( enclave_id, &ecall_return,
                                          (size_t)password_length,
                                          password, sizeof(password) );
    if ( sgx_status != SGX_SUCCESS ) {
        fprintf( stderr, "Enclave call failed.\n" );
        print_sgx_error( sgx_status );
    } else if ( ecall_return != EXIT_SUCCESS ) {
        fprintf( stderr, "The enclave could not generate the password.\n" );
    } else {
        printf( "Generated password: %s\n", password );
        exit_status = EXIT_SUCCESS;
    }

    /* Remove the password from untrusted memory once it is no longer needed. */
    explicit_bzero( password, sizeof(password) );
    return exit_status;
}

/*
 * Function   : generate_and_save
 * Description: Ask the enclave to generate a password and store it in a
 *              protected file. The enclave calls the Protected File System
 *              library, whose OCALLs perform the actual file operations in
 *              this process. The plaintext never reaches the application.
 * Inputs     : enclave_id - identifier of the loaded enclave.
 *              password_length - requested number of characters.
 *              output_file - path of the protected file to create.
 * Outputs    : Returns EXIT_SUCCESS or EXIT_FAILURE.
 */
static int generate_and_save( sgx_enclave_id_t enclave_id, uint32_t password_length,
                              const char *output_file )
{
    sgx_status_t sgx_status;
    int ecall_return = EXIT_FAILURE;

    sgx_status = ecall_generate_and_save( enclave_id, &ecall_return,
                                          password_length, output_file );
    if ( sgx_status != SGX_SUCCESS ) {
        fprintf( stderr, "Enclave call failed.\n" );
        print_sgx_error( sgx_status );
        return EXIT_FAILURE;
    }
    if ( ecall_return != EXIT_SUCCESS ) {
        fprintf( stderr, "The enclave could not save the password file: %s\n", output_file );
        print_enclave_error( ecall_return );
        return EXIT_FAILURE;
    }

    printf( "Password saved in protected file %s.\n", output_file );
    return EXIT_SUCCESS;
}

/*
 * Function   : load_and_show
 * Description: Ask the enclave to read a password from a protected file and
 *              display it.
 * Inputs     : enclave_id - identifier of the loaded enclave.
 *              input_file - path of the protected file.
 * Outputs    : Returns EXIT_SUCCESS or EXIT_FAILURE.
 */
static int load_and_show( sgx_enclave_id_t enclave_id, const char *input_file )
{
    char password[PASSWORD_MAX_LENGTH + 1];
    sgx_status_t sgx_status;
    int ecall_return = EXIT_FAILURE;
    int exit_status = EXIT_FAILURE;

    sgx_status = ecall_load_password( enclave_id, &ecall_return, input_file,
                                      password, (uint32_t)sizeof(password) );
    if ( sgx_status != SGX_SUCCESS ) {
        fprintf( stderr, "Enclave call failed.\n" );
        print_sgx_error( sgx_status );
    } else if ( ecall_return != EXIT_SUCCESS ) {
        fprintf( stderr, "The enclave could not read the password file: %s\n", input_file );
        print_enclave_error( ecall_return );
    } else {
        printf( "Recovered password: %s\n", password );
        exit_status = EXIT_SUCCESS;
    }

    /* Remove the password from untrusted memory once it is no longer needed. */
    explicit_bzero( password, sizeof(password) );
    return exit_status;
}

/*
 * Function   : print_enclave_error
 * Description: Display the error code returned by a Protected File System
 *              ECALL. Values below 0x1000 are errno values (e.g. ENOENT);
 *              larger values are SGX status codes (e.g. 0x3001, MAC mismatch).
 * Inputs     : error - value returned by the ECALL.
 * Outputs    : None.
 */
static void print_enclave_error( int error )
{
    if ( error == EXIT_FAILURE ) {
        return;   /* Invalid arguments or file contents; no further detail. */
    }
    if ( error >= 0x1000 ) {
        print_sgx_error( (sgx_status_t)error );
    } else {
        fprintf( stderr, "Error %d: %s\n", error, strerror( error ) );
    }
}

/*
 * Function   : show_help
 * Description: Display the available command-line options.
 * Inputs     : program_name - name used to invoke the application.
 * Outputs    : None.
 */
static void show_help( const char *program_name )
{
    printf( "Usage: %s -g [-l length] [-o filename]\n", program_name );
    printf( "       %s -i filename\n", program_name );
    printf( "       %s -h\n\n", program_name );
    printf( "  -g          Generate a password\n" );
    printf( "  -l length   Password length (%d to %d, default %d)\n",
            PASSWORD_MIN_LENGTH, PASSWORD_MAX_LENGTH, PASSWORD_DEFAULT_LENGTH );
    printf( "  -o filename Save the generated password in a protected file\n" );
    printf( "  -i filename Read and display a password stored in a protected file\n" );
    printf( "  -h          Display this help\n" );
}

/*
 * Function   : parse_password_length
 * Description: Convert a decimal argument into an integer value.
 * Inputs     : text - command-line argument to convert.
 * Outputs    : length - converted value when the argument is numeric.
 *              Returns 0 on success or -1 for an invalid number.
 */
static int parse_password_length( const char *text, long *length )
{
    char *end;

    *length = strtol( text, &end, 10 );
    if ( end == text || *end != '\0' ) {
        return -1;
    }

    return 0;
}
