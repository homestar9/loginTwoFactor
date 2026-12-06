/**
 * SecretCipher
 *
 * Encrypts and decrypts authenticator secrets, and knows which key each one was encrypted
 * with, so the key can be changed without anyone setting up their app again.
 *
 * - Secrets are encrypted with AES-256-GCM. GCM also detects a value that was altered.
 * - Every key has a short label: the first 8 hex characters of the SHA-256 of the key's
 *   bytes. The label is stored beside each secret. It identifies the key without revealing it.
 * - New secrets always use the current key (`encryptionKey`). A stored secret is read with
 *   whichever configured key matches its label (`encryptionKey` or one of
 *   `previousEncryptionKeys`).
 *
 * The stored value is `1.` followed by base64( 12-byte IV + ciphertext + 16-byte tag ). The
 * `1.` names this format, so a different cipher can be introduced later beside old rows.
 */
component singleton {

    property name="settings" inject="coldbox:moduleSettings:loginTwoFactor";
    property name="log"      inject="logbox:logger:{this}";

    variables.FORMAT_PREFIX = "1.";
    // Bound into every encryption. A value encrypted for another purpose with the same key
    // will not decrypt here.
    variables.ASSOCIATED_DATA = "loginTwoFactor:v1";

    /**
     * onDIComplete
     * Reads the keys from the module settings once the settings are injected.
     */
    function onDIComplete() {
        configure( variables.settings.encryptionKey, variables.settings.previousEncryptionKeys );
    }

    /**
     * configure
     *
     * Loads the current key and the older keys. Called at start-up with the module
     * settings. A problem with the keys is logged and remembered; while there is one,
     * encrypt() and decrypt() refuse to work.
     *
     * @encryptionKey          The current key: 32 random bytes as base64. Empty means none.
     * @previousEncryptionKeys Older keys, in the same form.
     */
    SecretCipher function configure( required string encryptionKey, array previousEncryptionKeys = [] ) {
        variables.keys         = {}; // label -> key as hex
        variables.currentLabel = "";
        variables.previous     = [];
        variables.problem      = "";

        try {
            if ( len( trim( arguments.encryptionKey ) ) ) {
                variables.currentLabel = addKey( arguments.encryptionKey, "encryptionKey" );
            }
            for ( var key in arguments.previousEncryptionKeys ) {
                variables.previous.append( addKey( key, "previousEncryptionKeys" ) );
            }
        } catch ( any e ) {
            if ( e.type != "loginTwoFactor.EncryptionKeyProblem" ) {
                rethrow;
            }
            variables.problem = e.message;
            if ( !isNull( variables.log ) ) {
                variables.log.error( "loginTwoFactor: #e.message# Authenticator codes cannot be set up or checked until this is fixed." );
            }
        }

        return this;
    }

    /**
     * isReady
     * True when there is a usable current key, so new secrets can be encrypted.
     */
    boolean function isReady() {
        return !len( variables.problem ) && len( variables.currentLabel ) > 0;
    }

    /**
     * getCurrentLabel
     * The label of the current key, or "" when there is none.
     */
    string function getCurrentLabel() {
        return variables.currentLabel;
    }

    /**
     * getPreviousLabels
     * The labels of the older keys that are still configured.
     */
    array function getPreviousLabels() {
        return variables.previous;
    }

    /**
     * hasKey
     *
     * True when a configured key has this label.
     *
     * @keyLabel The label stored beside a secret.
     */
    boolean function hasKey( required string keyLabel ) {
        return !len( variables.problem ) && variables.keys.keyExists( arguments.keyLabel );
    }

    /**
     * encrypt
     *
     * Encrypts a value with the current key. Returns `{ secret, keyLabel }` ready to store.
     * Throws `loginTwoFactor.EncryptionKeyProblem` when there is no usable current key.
     *
     * @plainText The value to protect.
     */
    struct function encrypt( required string plainText ) {
        if ( !isReady() ) {
            throw(
                type    = "loginTwoFactor.EncryptionKeyProblem",
                message = len( variables.problem ) ? variables.problem : "The encryptionKey setting is empty."
            );
        }

        var ivHex  = randomHex( 12 );
        var cipher = buildCipher( 1, variables.currentLabel, ivHex );
        var body   = cipher.doFinal( charsetDecode( arguments.plainText, "utf-8" ) );

        return {
            "secret"   : variables.FORMAT_PREFIX & toBase64( binaryDecode( ivHex & binaryEncode( body, "hex" ), "hex" ) ),
            "keyLabel" : variables.currentLabel
        };
    }

    /**
     * decrypt
     *
     * Returns the original value. Throws `loginTwoFactor.EncryptionKeyProblem` when no
     * configured key has the label, and `loginTwoFactor.UnreadableSecret` when the stored
     * value is damaged or was encrypted with a different key.
     *
     * @secret   The stored value.
     * @keyLabel The label stored beside it.
     */
    string function decrypt( required string secret, required string keyLabel ) {
        if ( len( variables.problem ) ) {
            throw( type = "loginTwoFactor.EncryptionKeyProblem", message = variables.problem );
        }
        if ( !variables.keys.keyExists( arguments.keyLabel ) ) {
            throw(
                type    = "loginTwoFactor.EncryptionKeyProblem",
                message = "A stored secret was encrypted with key [#arguments.keyLabel#], which is not in encryptionKey or previousEncryptionKeys."
            );
        }

        try {
            if ( left( arguments.secret, len( variables.FORMAT_PREFIX ) ) != variables.FORMAT_PREFIX ) {
                throw( type = "loginTwoFactor.UnreadableSecret", message = "Unknown format." );
            }
            var hex    = lCase( binaryEncode( binaryDecode( mid( arguments.secret, len( variables.FORMAT_PREFIX ) + 1, len( arguments.secret ) ), "base64" ), "hex" ) );
            var cipher = buildCipher( 2, arguments.keyLabel, left( hex, 24 ) );
            return charsetEncode( cipher.doFinal( binaryDecode( mid( hex, 25, len( hex ) ), "hex" ) ), "utf-8" );
        } catch ( any e ) {
            throw(
                type    = "loginTwoFactor.UnreadableSecret",
                message = "A stored secret could not be decrypted. It is damaged or was encrypted with a different key."
            );
        }
    }

    /**
     * addKey
     *
     * Checks one key, stores it under its label and returns the label.
     *
     * @key     The key as base64.
     * @setting The setting it came from, for the error message.
     */
    private string function addKey( required string key, required string setting ) {
        var hex = "";
        try {
            hex = lCase( binaryEncode( binaryDecode( trim( arguments.key ), "base64" ), "hex" ) );
        } catch ( any e ) {
            throw( type = "loginTwoFactor.EncryptionKeyProblem", message = "A key in #arguments.setting# is not valid base64." );
        }
        if ( len( hex ) != 64 ) {
            throw(
                type    = "loginTwoFactor.EncryptionKeyProblem",
                message = "A key in #arguments.setting# is #len( hex ) / 2# bytes long. It must be 32 bytes: create one with generateSecretKey( ""AES"", 256 )."
            );
        }

        var digest = createObject( "java", "java.security.MessageDigest" ).getInstance( "SHA-256" );
        var label  = left( lCase( binaryEncode( digest.digest( binaryDecode( hex, "hex" ) ), "hex" ) ), 8 );

        if ( variables.keys.keyExists( label ) ) {
            throw(
                type    = "loginTwoFactor.EncryptionKeyProblem",
                message = "The same key appears twice in encryptionKey and previousEncryptionKeys."
            );
        }

        variables.keys[ label ] = hex;
        return label;
    }

    /**
     * buildCipher
     *
     * Returns a Java cipher ready to encrypt or decrypt.
     *
     * @mode     1 to encrypt, 2 to decrypt (javax.crypto.Cipher constants).
     * @keyLabel Which key to use.
     * @ivHex    The 12-byte initialisation vector, as hex.
     */
    private any function buildCipher( required numeric mode, required string keyLabel, required string ivHex ) {
        var keySpec = createObject( "java", "javax.crypto.spec.SecretKeySpec" ).init(
            binaryDecode( variables.keys[ arguments.keyLabel ], "hex" ),
            "AES"
        );
        var gcmSpec = createObject( "java", "javax.crypto.spec.GCMParameterSpec" ).init(
            javacast( "int", 128 ),
            binaryDecode( arguments.ivHex, "hex" )
        );
        var cipher = createObject( "java", "javax.crypto.Cipher" ).getInstance( "AES/GCM/NoPadding" );
        cipher.init( javacast( "int", arguments.mode ), keySpec, gcmSpec );
        cipher.updateAAD( charsetDecode( variables.ASSOCIATED_DATA, "utf-8" ) );
        return cipher;
    }

    /**
     * randomHex
     *
     * Returns secure random bytes as hex. See Totp.randomHex() for why a KeyGenerator is used.
     *
     * @byteCount How many bytes.
     */
    private string function randomHex( required numeric byteCount ) {
        var generator = createObject( "java", "javax.crypto.KeyGenerator" ).getInstance( "HmacSHA256" );
        generator.init( javacast( "int", arguments.byteCount * 8 ) );
        return lCase( binaryEncode( generator.generateKey().getEncoded(), "hex" ) );
    }

}
