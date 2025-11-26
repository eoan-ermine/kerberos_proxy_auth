#pragma once

#include <string>
#include <vector>
#include <stdexcept>

#include <gssapi/gssapi.h>
#include <gssapi/gssapi_krb5.h>
#include <openssl/buffer.h>
#include <openssl/evp.h>

// Exception hierarchy for Kerberos Proxy Authentication library
namespace kerberos_proxy_auth {

// Base exception class for all Kerberos proxy authentication errors
class Exception : public std::runtime_error {
public:
    explicit Exception(const std::string& message)
        : std::runtime_error(message) {}

    explicit Exception(const char* message)
        : std::runtime_error(message) {}
};

// Exception for GSSAPI-specific errors
class GSSAPIException : public Exception {
private:
    OM_uint32 major_status_;
    OM_uint32 minor_status_;

public:
    explicit GSSAPIException(const std::string& message, OM_uint32 maj_stat, OM_uint32 min_stat)
        : Exception(message), major_status_(maj_stat), minor_status_(min_stat) {}

    OM_uint32 getMajorStatus() const { return major_status_; }
    OM_uint32 getMinorStatus() const { return minor_status_; }

    static std::string getStatusString(OM_uint32 maj_stat, OM_uint32 min_stat) {
        OM_uint32 maj, min;
        gss_buffer_desc status_string;
        OM_uint32 msg_ctx = 0;

        std::string result;

        // Get major status message
        maj = gss_display_status(&min, maj_stat, GSS_C_GSS_CODE, GSS_C_NO_OID,
                                &msg_ctx, &status_string);
        if (maj == GSS_S_COMPLETE) {
            result += "GSS Major: ";
            result += std::string(static_cast<char*>(status_string.value), status_string.length);
            gss_release_buffer(&min, &status_string);
        }

        // Get minor status message
        msg_ctx = 0;
        maj = gss_display_status(&min, min_stat, GSS_C_MECH_CODE, GSS_C_NO_OID,
                                &msg_ctx, &status_string);
        if (maj == GSS_S_COMPLETE) {
            if (!result.empty()) result += "; ";
            result += "GSS Minor: ";
            result += std::string(static_cast<char*>(status_string.value), status_string.length);
            gss_release_buffer(&min, &status_string);
        }

        return result;
    }
};

// Exception for credential-related errors
class CredentialException : public Exception {
public:
    explicit CredentialException(const std::string& message)
        : Exception(message) {}
};

// Exception for authentication failures
class AuthenticationException : public Exception {
public:
    explicit AuthenticationException(const std::string& message)
        : Exception(message) {}
};

// Exception for token processing errors
class TokenException : public Exception {
public:
    explicit TokenException(const std::string& message)
        : Exception(message) {}
};

// Exception for invalid input parameters
class InvalidArgumentException : public Exception {
public:
    explicit InvalidArgumentException(const std::string& message)
        : Exception(message) {}
};

// Exception for system/resource errors
class SystemException : public Exception {
public:
    explicit SystemException(const std::string& message)
        : Exception(message) {}
};

class Credentials {
public:
  static gss_cred_id_t getDefault() {
    gss_cred_id_t credentials = GSS_C_NO_CREDENTIAL;
    OM_uint32 maj, min;

    maj = gss_acquire_cred(&min, GSS_C_NO_NAME, 0, GSS_C_NO_OID_SET,
                           GSS_C_INITIATE, &credentials, NULL, NULL);
    if (maj != GSS_S_COMPLETE) {
      throw kerberos_proxy_auth::GSSAPIException(
          "Failed to acquire default Kerberos credentials", maj, min);
    }

    return credentials;
  }

  static gss_cred_id_t get(const std::string &proxyLogin,
                           const std::string &proxyPass) {
    if (proxyLogin.empty()) {
        throw kerberos_proxy_auth::InvalidArgumentException("Proxy login cannot be empty");
    }
    if (proxyPass.empty()) {
        throw kerberos_proxy_auth::InvalidArgumentException("Proxy password cannot be empty");
    }

    gss_cred_id_t credentials = GSS_C_NO_CREDENTIAL;
    OM_uint32 maj, min;
    gss_name_t username = GSS_C_NO_NAME;

    gss_buffer_desc name_buf;
    name_buf.value = const_cast<char*>(proxyLogin.c_str());
    name_buf.length = proxyLogin.length();

    maj = gss_import_name(&min, &name_buf, GSS_C_NT_USER_NAME, &username);
    if (maj != GSS_S_COMPLETE) {
      throw kerberos_proxy_auth::GSSAPIException(
          "Failed to import proxy login as GSS name", maj, min);
    }

    gss_buffer_desc pass_buf;
    pass_buf.value = const_cast<char*>(proxyPass.c_str());
    pass_buf.length = proxyPass.length();

    gss_OID_set_desc oids;
    oids.count = 1;
    oids.elements = const_cast<gss_OID_desc*>(gss_mech_krb5);

    maj = gss_acquire_cred_with_password(&min, username, &pass_buf, 0, &oids,
                                         GSS_C_INITIATE, &credentials, NULL,
                                         NULL);

    if (maj != GSS_S_COMPLETE) {
      gss_release_name(&min, &username);
      throw kerberos_proxy_auth::GSSAPIException(
          "Failed to acquire Kerberos credentials with password", maj, min);
    }

    gss_release_name(&min, &username);
    return credentials;
  }
};

class Authenticator {
public:
  Authenticator(gss_cred_id_t credentials)
      : credentials_(credentials), ctx_(GSS_C_NO_CONTEXT),
        target_(GSS_C_NO_NAME), complete_(false) {}
  ~Authenticator() {
    OM_uint32 min;

    if (ctx_ != GSS_C_NO_CONTEXT)
      gss_delete_sec_context(&min, &ctx_, GSS_C_NO_BUFFER);

    if (target_ != GSS_C_NO_NAME)
      gss_release_name(&min, &target_);

    if (credentials_ != GSS_C_NO_CREDENTIAL)
        gss_release_cred(&min, &credentials_);
  }

  using OutToken = std::string;
  OutToken start(const std::string &proxyHost) {
    if (proxyHost.empty()) {
        throw kerberos_proxy_auth::InvalidArgumentException("Proxy host cannot be empty");
    }

    complete_ = false;

    std::string name = "HTTP@" + proxyHost;

    gss_buffer_desc nameBuf;
    nameBuf.value = const_cast<char*>(name.c_str());
    nameBuf.length = name.size();

    OM_uint32 maj, min;
    maj = gss_import_name(&min, &nameBuf, GSS_C_NT_HOSTBASED_SERVICE, &target_);
    if(maj != GSS_S_COMPLETE) {
        throw kerberos_proxy_auth::GSSAPIException(
            "Failed to import target name for authentication", maj, min);
    }

    return makeToken(GSS_C_NO_BUFFER);
  }

  OutToken processChallenge(const std::string &base64Token) {
    if (base64Token.empty()) {
        throw kerberos_proxy_auth::InvalidArgumentException("Base64 token cannot be empty");
    }

    auto token = base64Decode(base64Token);

    gss_buffer_desc input;
    input.value = token.data();
    input.length = token.size();

    return makeToken(&input);
  }

  bool isComplete() const { return complete_; }

private:
  OutToken makeToken(const gss_buffer_t input) {
    OM_uint32 maj, min;
    gss_buffer_desc output = GSS_C_EMPTY_BUFFER;

    maj = gss_init_sec_context(
        &min, credentials_, &ctx_, target_, (gss_OID)gss_mech_krb5,
        GSS_C_MUTUAL_FLAG | GSS_C_REPLAY_FLAG, 0, GSS_C_NO_CHANNEL_BINDINGS,
        input ? input : GSS_C_NO_BUFFER, NULL, &output, NULL, NULL);

    std::string outToken;
    if (output.length > 0) {
      outToken = base64Encode(output.value, output.length);
      gss_release_buffer(&min, &output);
    } else {
      outToken.clear();
    }

    if (maj == GSS_S_COMPLETE) {
      complete_ = true;
    } else if (maj != GSS_S_CONTINUE_NEEDED) {
      throw kerberos_proxy_auth::GSSAPIException(
          "GSSAPI security context initialization failed", maj, min);
    }

    return outToken;
  }

  static std::string base64Encode(const void *data, size_t len) {
    if (!data && len > 0) {
        throw kerberos_proxy_auth::InvalidArgumentException("Invalid data pointer for base64 encoding");
    }

    BIO *bio, *b64;
    BUF_MEM *bufferPtr;

    b64 = BIO_new(BIO_f_base64());
    if (!b64) {
        throw kerberos_proxy_auth::SystemException("Failed to create BIO for base64 encoding");
    }

    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    bio = BIO_new(BIO_s_mem());
    if (!bio) {
        BIO_free(b64);
        throw kerberos_proxy_auth::SystemException("Failed to create BIO memory buffer for base64 encoding");
    }

    b64 = BIO_push(b64, bio);

    int result = BIO_write(b64, data, len);
    if (result <= 0) {
        BIO_free_all(b64);
        throw kerberos_proxy_auth::TokenException("Failed to write data to base64 encoder");
    }

    result = BIO_flush(b64);
    if (result <= 0) {
        BIO_free_all(b64);
        throw kerberos_proxy_auth::TokenException("Failed to flush base64 encoder");
    }

    BIO_get_mem_ptr(b64, &bufferPtr);

    std::string out(bufferPtr->data, bufferPtr->length);
    BIO_free_all(b64);
    return out;
  }

  static std::vector<uint8_t> base64Decode(const std::string &s) {
    if (s.empty()) {
        return std::vector<uint8_t>();
    }

    BIO *bio, *b64;
    std::vector<uint8_t> out(s.size());

    b64 = BIO_new(BIO_f_base64());
    if (!b64) {
        throw kerberos_proxy_auth::SystemException("Failed to create BIO for base64 decoding");
    }

    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);

    bio = BIO_new_mem_buf(s.data(), s.size());
    if (!bio) {
        BIO_free(b64);
        throw kerberos_proxy_auth::SystemException("Failed to create BIO memory buffer for base64 decoding");
    }

    bio = BIO_push(b64, bio);

    int decoded = BIO_read(bio, out.data(), out.size());
    if (decoded < 0) {
        BIO_free_all(bio);
        throw kerberos_proxy_auth::TokenException("Failed to decode base64 token");
    }
    out.resize(decoded);

    BIO_free_all(bio);
    return out;
  }

private:
  gss_cred_id_t credentials_;
  gss_ctx_id_t ctx_;
  gss_name_t target_;
  bool complete_;
};

} // namespace kerberos_proxy_auth