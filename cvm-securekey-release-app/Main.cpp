//-------------------------------------------------------------------------------------------------
// <copyright file="Main.cpp" company="Microsoft Corporation">
// Copyright (c) Microsoft Corporation.  All rights reserved.
// </copyright>
//-------------------------------------------------------------------------------------------------

// TODO: Run CodeQL, static analysis on the native code. Also enable it in the repo.

#ifdef _MSC_VER
#pragma warning(disable : 4996) // suppress MSVC deprecation of getenv
#endif

#include <iostream>
#include <sstream>
#include <stdarg.h>
#include <fstream>
#include <vector>
#include <iostream>
#include <string>
#include <algorithm>
#include <thread>
#include <boost/algorithm/string.hpp>
#include <nlohmann/json.hpp>
#include "AttestationUtil.h"
#include "Constants.h"

#ifdef PLATFORM_UNIX
#include <unistd.h> // getopt, optarg, optind, symlink
#include <sys/stat.h>

// ---------------------------------------------------------------------------
// The attestation library (libazguestattestation.so) was built on Ubuntu
// where curl's compiled-in CA path is /etc/ssl/certs/ca-certificates.crt.
// Inside the library, AttestationLibUtils.cpp does:
//
//   curl_easy_getinfo(curl, CURLINFO_CAINFO, &cainfo);   // Ubuntu default
//   if (cainfo && stat(cainfo, &buf) == 0)
//       curl_easy_setopt(curl, CURLOPT_CAINFO, cainfo);  // use it
//   else
//       curl_easy_setopt(curl, CURLOPT_CAINFO, "curl-ca-bundle.crt"); // CWD
//
// On RHEL/Fedora the Ubuntu path doesn't exist, and neither does
// curl-ca-bundle.crt, so every HTTPS call (MAA, AAD) fails with
// "Problem with the SSL CA cert (path? access rights?)".
//
// Because the library explicitly sets CURLOPT_CAINFO, the CURL_CA_BUNDLE
// env var is ignored.
//
// Fix: create a curl-ca-bundle.crt symlink in CWD pointing to the real
// system CA bundle.  The library resolves the bare relative path from CWD.
// ---------------------------------------------------------------------------
static void ensure_ca_bundle()
{
    struct stat st;

    // If curl-ca-bundle.crt already exists in CWD, nothing to do.
    if (stat("curl-ca-bundle.crt", &st) == 0)
        return;

    // Ordered list of CA bundle paths across distros.
    static const char *candidates[] = {
        "/etc/ssl/certs/ca-certificates.crt",   // Debian / Ubuntu
        "/etc/pki/tls/certs/ca-bundle.crt",     // RHEL / Fedora / CentOS
        "/etc/ssl/ca-bundle.pem",               // SUSE
        "/etc/pki/tls/cacert.pem",              // older RHEL
        "/etc/ssl/cert.pem",                    // Alpine / macOS
        nullptr
    };

    for (const char **p = candidates; *p; ++p)
    {
        if (stat(*p, &st) == 0 && S_ISREG(st.st_mode))
        {
            if (symlink(*p, "curl-ca-bundle.crt") == 0)
                fprintf(stderr, "Info: created CA symlink ./curl-ca-bundle.crt -> %s\n", *p);
            return;
        }
    }
}
#endif // PLATFORM_UNIX

#ifndef PLATFORM_UNIX
// Simple getopt implementation for Windows (getopt is POSIX-only)
static char *optarg = nullptr;
static int optind = 1;
static int getopt(int argc, char *const argv[], const char *optstring)
{
    if ((argv == nullptr) ||
        (optind >= argc) ||
        (argv[optind][0] != '-') ||
        (argv[optind][0] == 0))
    {
        return -1;
    }

    int opt = argv[optind][1];
    const char *p = strchr(optstring, opt);

    if (p == nullptr)
    {
        return '?';
    }
    if (p[1] == ':')
    {
        optind++;
        if (optind >= argc)
        {
            return '?';
        }
        optarg = argv[optind];
        optind++;
    }
    else
    {
        optind++;
    }
    return opt;
}
#endif // !PLATFORM_UNIX

void usage(char *programName)
{
    printf("Usage: \n");
    printf("\tAttestation only (obtain MAA token):\n");
    printf("\t\t%s -a <attestation-endpoint> [-n nonce]\n", programName);
    printf("\t\tPrints the MAA JWT to stdout; no -k or operation flag is needed.\n");
    printf("\n");
    printf("\tRelease RSA or EC key:\n");
    printf("\t\t%s -a <attestation-endpoint> -n <optional-nonce> -k KeyURL -c (imds|sp) -r \n", programName);
    printf("\n");
    printf("\tRelease RSA key and wrap symmetric key:\n");
    printf("\t\t%s -a <attestation-endpoint> -n <optional-nonce> -k KEYURL -c (imds|sp) -s symkey -w \n", programName);
    printf("\n");
    printf("\tRelease RSA key and unwrap symmetric key:\n");
    printf("\t\t%s -a <attestation-endpoint> -n <optional-nonce> -k KEYURL -c (imds|sp) -s base64(wrappedSymKey) -u [-H oaep_hash] [-G mgf1_hash]\n", programName);
    printf("\n");
    printf("\tBatch unwrap from JSON file (one SKR, many unwraps):\n");
    printf("\t\t%s -a <attestation-endpoint> -n <optional-nonce> -k KEYURL -c (imds|sp) -B <json-file|-|inline> [-H oaep_hash] [-G mgf1_hash]\n", programName);
    printf("\n");
    printf("\tBatch JSON format (input):\n");
    printf("\t  { \"keys\": [ { \"id\": \"label\", \"wrapped\": \"base64...\" }, ... ] }\n");
    printf("\tBatch JSON format (output on stdout):\n");
    printf("\t  { \"results\": [ { \"id\": \"label\", \"unwrapped\": \"plaintext\" }, ... ] }\n");
    printf("\n");
    printf("\tHash algorithm options (for -u/-B unwrap only):\n");
    printf("\t\t-H <hash>  OAEP hash algorithm: sha256, sha384, sha512 (default: sha256)\n");
    printf("\t\t-G <hash>  MGF1 hash algorithm: sha256, sha384, sha512 (default: same as -H)\n");
    printf("\n\t-a <attestation-endpoint> selects the MAA endpoint; used alone, obtains only the MAA token.\n");
    printf("\t-t is an alias for -r (perform SKR).\n");
    printf("\t-m <ARM-resource-id|client_id=GUID|object_id=GUID> selects a managed identity.\n");
    printf("\t-p <RSA-OAEP|RSA1.5> selects symmetric-key wrapping padding (default RSA-OAEP/SHA-256).\n");
    printf("\tSKR_AUTH_TOKEN supplies a bearer token instead of IMDS/service-principal authentication.\n");
#ifdef _WIN32
    printf("\tWindows only (undocumented FVE API; administrator required for disk operations):\n");
    printf("\t-P -v <volume> -k <key-url> -N <numerical-password>: add ADE public-key protector\n");
    printf("\t-o -v <volume>: unlock using ADE protector metadata\n");
    printf("\t-u -v <volume>: unwrap numerical password from ADE protector metadata\n");
    printf("\t-e -i <identifier> -k <key-url>: import released RSA key into TPM\n");
    printf("\t-M: explicitly send no client certificate to optional-mTLS SKR endpoints\n");
#endif
}

enum class Operation
{
    None,
    WrapKey,
    UnwrapKey,
    BatchUnwrap,
    ReleaseKey,
    AddPublicProtector,
    UnlockVolume,
    EscrowKey,
    Undefined
};

// Check if tracing is to be enabled for SKR in the env.
void set_tracing(void)
{
    auto skr_trace_flag = std::getenv("SKR_TRACE_ON");
    if(skr_trace_flag != nullptr && strlen(skr_trace_flag) > 0)
    {
        if(strcmp(skr_trace_flag, "1") ==0 || strcmp(skr_trace_flag, "2") ==0)
        {
            std::cerr<< "Tracing is enabled" <<std::endl;
            Util::set_trace(true);
            Util::set_trace_level(atoi(skr_trace_flag));
        }
        else
        {
            std::cerr<<"Invalid value for SKR_TRACE_ON!"<<std::endl;
            exit(-1);
        }
    }
}

int main(int argc, char *argv[])
{
    if (argc == 1)
    {
        usage(argv[0]);
        return EXIT_USAGE;
    }
#ifdef _WIN32
    (void)HeapSetInformation(nullptr, HeapEnableTerminationOnCorruption, nullptr, 0);
#endif
#ifdef PLATFORM_UNIX
    ensure_ca_bundle();
#endif
    set_tracing();
    TRACE_OUT("Main started");
    std::string attestation_url;
    std::string nonce;
    std::string sym_key;
    std::string key_enc_key_url;
    std::string oaep_hash = "sha256"; // default OAEP hash
    std::string mgf1_hash;            // empty = same as oaep_hash
    std::string batch_input;           // -B: JSON file path, "-" for stdin, or inline JSON
    std::string volume, numerical_password, escrow_identifier;
    bool hash_option = false;
    Operation op = Operation::None;
    Util::AkvCredentialSource akv_credential_source = Util::AkvCredentialSource::Imds;

    bool success = false;
    int retVal = 0;
    try
    {
    auto select_operation = [&op](Operation selected) {
        if (op != Operation::None && op != selected)
            throw skr_error(EXIT_USAGE, "Select only one operation");
        op = selected;
    };
    int opt;
    while ((opt = getopt(argc, argv, "a:n:k:c:s:uwrtB:H:G:m:Mp:PN:v:oei:h")) != -1)
    {
        switch (opt)
        {
        case 'h':
            usage(argv[0]);
            return EXIT_OK;
        case 'a':
            attestation_url.assign(optarg);
            TRACE_OUT("attestation_url: %s", attestation_url.c_str());
            break;
        case 'n':
            nonce.assign(optarg);
            TRACE_OUT("nonce: %s", nonce.c_str());
            break;
        case 'k':
            key_enc_key_url.assign(optarg);
            TRACE_OUT("key_enc_key_url: %s", key_enc_key_url.c_str());
            break;
        case 'c':
            if (strcmp(optarg, "imds") == 0)
            {
                akv_credential_source = Util::AkvCredentialSource::Imds;
            }
            else if (strcmp(optarg, "sp") == 0)
            {
                akv_credential_source = Util::AkvCredentialSource::EnvServicePrincipal;
            }
            else
                throw skr_error(EXIT_USAGE, "Credential source must be imds or sp");
            TRACE_OUT("akv_credential_source: %d", static_cast<int>(akv_credential_source));
            break;
        case 'u':
            select_operation(Operation::UnwrapKey);
            TRACE_OUT("op: %d", static_cast<int>(op));
            break;
        case 'w':
            select_operation(Operation::WrapKey);
            TRACE_OUT("op: %d", static_cast<int>(op));
            break;
        case 's':
            sym_key.assign(optarg);
            TRACE_OUT("sym_key: %s", sym_key.c_str());
            break;
        case 'r':
        case 't':
            select_operation(Operation::ReleaseKey);
            TRACE_OUT("op: %d", static_cast<int>(op));
            break;
        case 'B':
            batch_input.assign(optarg);
            select_operation(Operation::BatchUnwrap);
            TRACE_OUT("op: BatchUnwrap, input: %s", batch_input.c_str());
            break;
        case 'H':
            hash_option = true;
            oaep_hash.assign(optarg);
            TRACE_OUT("oaep_hash: %s", oaep_hash.c_str());
            break;
        case 'G':
            hash_option = true;
            mgf1_hash.assign(optarg);
            TRACE_OUT("mgf1_hash: %s", mgf1_hash.c_str());
            break;
        case 'm':
            Util::set_managed_identity(optarg);
            break;
        case 'p':
            Util::set_padding_algorithm(optarg);
            break;
#ifdef _WIN32
        case 'M':
            Util::set_use_mtls(true);
            break;
        case 'P':
            select_operation(Operation::AddPublicProtector);
            break;
        case 'N':
            numerical_password = optarg;
            break;
        case 'v':
            volume = optarg;
            break;
        case 'o':
            select_operation(Operation::UnlockVolume);
            break;
        case 'e':
            select_operation(Operation::EscrowKey);
            break;
        case 'i':
            escrow_identifier = optarg;
            break;
#endif
        case ':':
            throw skr_error(EXIT_USAGE, "Option needs a value");
        default:
            throw skr_error(EXIT_USAGE, "Unknown option or missing option value; use -h for usage");
        }
    }

        if (optind < argc)
            throw skr_error(EXIT_USAGE, "Unexpected positional argument: " + std::string(argv[optind]));
        if (hash_option && (Util::get_padding_algorithm() == "RSA1.5" ||
            (op != Operation::UnwrapKey && op != Operation::BatchUnwrap)))
            throw skr_error(EXIT_USAGE, "-H/-G apply only to RSA-OAEP unwrap operations");
        const bool disk_metadata = op == Operation::UnlockVolume ||
            (op == Operation::UnwrapKey && !volume.empty() && sym_key.empty());
        if (op != Operation::None && !disk_metadata && key_enc_key_url.empty())
            throw skr_error(EXIT_USAGE, "This operation requires -k <key-url>");
        if (op == Operation::None && (attestation_url.empty() || !key_enc_key_url.empty()))
            throw skr_error(EXIT_USAGE, "Select an operation, or provide -a <endpoint> for attestation only");
        if ((op == Operation::WrapKey || op == Operation::UnwrapKey) && !disk_metadata && sym_key.empty())
            throw skr_error(EXIT_USAGE, "Wrap/unwrap requires -s <value>");
        if (op == Operation::AddPublicProtector && (volume.empty() || numerical_password.empty()))
            throw skr_error(EXIT_USAGE, "Adding a protector requires -v <volume> and -N <numerical-password>");
        if (op == Operation::UnlockVolume && volume.empty())
            throw skr_error(EXIT_USAGE, "Unlock requires -v <volume>");
        if (op == Operation::EscrowKey && escrow_identifier.empty())
            throw skr_error(EXIT_USAGE, "TPM import requires -i <identifier>");
#ifdef AZURE_LOCAL
        if (op == Operation::AddPublicProtector || op == Operation::UnlockVolume || op == Operation::EscrowKey)
            throw skr_error(EXIT_USAGE, "Windows disk/TPM operations are unavailable on Azure Local");
#endif
        std::string result;
        switch (op)
        {
        case Operation::None:
            std::cout << Util::GetMAAToken(attestation_url, nonce) << std::endl;
            break;
        case Operation::WrapKey:
            result = Util::WrapKey(attestation_url, nonce, sym_key, key_enc_key_url, akv_credential_source);
            std::cout << result << std::endl;
            break;
        case Operation::UnwrapKey:
#ifdef _WIN32
            if (disk_metadata)
            {
                std::cout << Util::UnwrapNumericalPassword(volume) << std::endl;
                break;
            }
#endif
            result = Util::UnwrapKey(attestation_url, nonce, sym_key, key_enc_key_url, akv_credential_source,
                                    oaep_hash, mgf1_hash);
            std::cout << result << std::endl;
            break;
        case Operation::BatchUnwrap:
        {
            // Read batch JSON: from file, stdin ("-"), or inline JSON string
            std::string batch_json;
            if (batch_input == "-")
            {
                std::ostringstream ss;
                ss << std::cin.rdbuf();
                batch_json = ss.str();
            }
            else if (!batch_input.empty() && batch_input[0] == '{')
            {
                batch_json = batch_input; // inline JSON on command line
            }
            else
            {
                std::ifstream ifs(batch_input);
                if (!ifs.is_open())
                {
                    std::cerr << "Failed to open batch JSON file: " << batch_input << std::endl;
                    return EXIT_FAILURE;
                }
                std::ostringstream ss;
                ss << ifs.rdbuf();
                batch_json = ss.str();
            }
            result = Util::UnwrapKeyBatch(attestation_url, nonce, batch_json,
                                          key_enc_key_url, akv_credential_source,
                                          oaep_hash, mgf1_hash);
            std::cout << result << std::endl;
            break;
        }
        case Operation::ReleaseKey:
            success = Util::ReleaseKey(attestation_url, nonce, key_enc_key_url, akv_credential_source);
            retVal = success ? EXIT_SUCCESS : EXIT_FAILURE;
            break;
#ifdef _WIN32
        case Operation::AddPublicProtector:
            Util::AddPublicProtectorDataVolume(attestation_url, nonce, volume, key_enc_key_url,
                                                numerical_password, akv_credential_source);
            std::cout << "{\"IsAddPublicProtectorSuccess\":true}" << std::endl;
            break;
        case Operation::UnlockVolume:
            Util::UnlockDataVolume(volume);
            std::cout << "{\"IsUnlockVolumeSuccess\":true}" << std::endl;
            break;
        case Operation::EscrowKey:
            Util::EscrowKey(attestation_url, nonce, key_enc_key_url, escrow_identifier, akv_credential_source);
            std::cout << "{\"IsEscrowKeySuccess\":true}" << std::endl;
            break;
#endif
        default:
            usage(argv[0]);
            retVal = EXIT_FAILURE;
        }
    }
    catch (skr_error &e)
    {
        std::cerr << e.what() << std::endl;
        retVal = e.exit_code;
    }
    catch (std::exception &e)
    {
        std::cerr << "Exception occured. Details: " << e.what() << std::endl;
        retVal = EXIT_FAILURE;
    }

    return retVal;
}
