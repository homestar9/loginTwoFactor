/**
 * loginTwoFactor
 *
 * Supplies two-factor methods (authenticator app codes, codes sent by email or text message,
 * and recovery codes) for the `cblogin` module. The module has no dependencies. `cblogin` finds the provider by its WireBox name and
 * calls three methods on it, so `cblogin` is not a declared dependency either.
 */
component {

    this.title          = "loginTwoFactor";
    this.author         = "Angry Sam Productions";
    this.webURL         = "https://github.com/homestar9/loginTwoFactor";
    this.description    = "Two-factor authentication (2FA) methods for cblogin";
    this.modelNamespace = "loginTwoFactor";
    // The mapping lets a host (and this module's test harness) extend or reference
    // loginTwoFactor.models.* by path.
    this.cfmapping      = "loginTwoFactor";
    // Every model is mapped in onLoad() with an explicit WireBox name.
    this.autoMapModels  = false;

    /**
     * Declares the default settings and the module's interception point.
     */
    function configure() {
        variables.settings = settingDefaults();

        variables.interceptorSettings = {
            customInterceptionPoints : [ "onTwoFactorEnrolled" ]
        };
    }

    /**
     * Maps the models and repairs nested settings the host only partly overrode.
     */
    function onLoad() {
        // ColdBox merges a host's moduleSettings one level deep, so a host that sets only
        // `lockout.minutes` would lose `lockout.maxFailures`. Put the missing defaults back.
        backfillDefaults( variables.settings, settingDefaults() );

        binder.map( "Totp@loginTwoFactor" ).to( "#moduleMapping#.models.Totp" ).asSingleton();
        binder.map( "RecoveryCodes@loginTwoFactor" ).to( "#moduleMapping#.models.RecoveryCodes" ).asSingleton();
        binder.map( "SentCodes@loginTwoFactor" ).to( "#moduleMapping#.models.SentCodes" ).asSingleton();
        binder.map( "MailSender@loginTwoFactor" ).to( "#moduleMapping#.models.senders.MailSender" ).asSingleton();
        binder.map( "TwilioSender@loginTwoFactor" ).to( "#moduleMapping#.models.senders.TwilioSender" ).asSingleton();
        binder.map( "SecretCipher@loginTwoFactor" ).to( "#moduleMapping#.models.SecretCipher" ).asSingleton();
        binder.map( "TwoFactorService@loginTwoFactor" ).to( "#moduleMapping#.models.TwoFactorService" ).asSingleton();
        binder.map( "TwoFactorProvider@loginTwoFactor" ).to( "#moduleMapping#.models.TwoFactorProvider" ).asSingleton();
        binder.map( "SqlTwoFactorStorage@loginTwoFactor" ).to( "#moduleMapping#.models.storage.SqlTwoFactorStorage" ).asSingleton();
        // Memory storage must be one shared instance, or each caller would get an empty store.
        binder.map( "MemoryTwoFactorStorage@loginTwoFactor" ).to( "#moduleMapping#.models.storage.MemoryTwoFactorStorage" ).asSingleton();

        if ( variables.settings.storage == "MemoryTwoFactorStorage@loginTwoFactor" ) {
            log.warn( "loginTwoFactor is using memory storage. Every enrolment is lost when the application restarts, and users then log in with a password alone. Use it for tests and local trials only." );
        }
    }

    /**
     * Fired when the module is unloaded.
     */
    function onUnload() {
    }

    /**
     * The shipped default settings. Declare new defaults here and nowhere else.
     */
    private struct function settingDefaults() {
        return {
            // WireBox name of the storage. See interfaces/ITwoFactorStorage.cfc to write your own.
            "storage"                : "SqlTwoFactorStorage@loginTwoFactor",
            // Base64 AES-256 key that encrypts authenticator secrets. Create one with
            // generateSecretKey( "AES", 256 ) and keep it in the environment, not in code.
            // While it is empty nobody can enrol an authenticator app.
            "encryptionKey"          : "",
            // Older keys, kept only until reencryptAll() has moved every secret to the current key.
            "previousEncryptionKeys" : [],
            // The name the authenticator app shows beside the account, e.g. "My Site".
            "issuer"                 : "",
            // Which methods a user may newly enrol. A method a user already confirmed keeps
            // being asked for at login until it is disabled or the user is reset.
            "methods"                : { "totp" : true, "recovery" : true, "email" : false, "sms" : false },
            // WireBox name of the host component that says who must set up two-factor at
            // login (cblogin's required set-up). See interfaces/ITwoFactorEnrolmentPolicy.cfc.
            // Empty: nobody is required, and no proof code is offered.
            "enrolmentPolicy"        : "",
            // WireBox names of the components that deliver emailed and texted codes.
            // See interfaces/ITwoFactorSender.cfc to write your own.
            "senders"                : { "email" : "MailSender@loginTwoFactor", "sms" : "TwilioSender@loginTwoFactor" },
            // The "from" address of emailed codes. Empty uses cbmailservices' default sender.
            "email"                  : { "from" : "" },
            // Twilio account for texted codes. Keep the token in the environment, not in code.
            // `from` is a phone number ("+14155550123") or a Messaging Service id ("MG...").
            "twilio"                 : { "accountSid" : "", "authToken" : "", "from" : "" },
            // Country calling codes a phone number may have, e.g. [ "1", "44" ]. Empty allows all.
            "smsCountryCodes"        : [],
            // How long an emailed or texted code works.
            "codeMinutes"            : 10,
            // Most codes sent to one user (email and SMS together) per window of minutes.
            "sendLimit"              : { "maxSends" : 5, "perMinutes" : 60 },
            // Wrong codes allowed before a user is locked, and how long the lock lasts.
            "lockout"                : { "maxFailures" : 5, "minutes" : 15 },
            // Table name prefix for SqlTwoFactorStorage: <prefix>User, <prefix>Method, <prefix>RecoveryCode.
            "tablePrefix"            : "twoFactor",
            // Datasource for SqlTwoFactorStorage. Empty uses the application's default datasource.
            "datasource"             : ""
        };
    }

    /**
     * Fills in keys that are in `defaults` but missing from `target`, at any depth.
     * Values the host set always win.
     *
     * @target   The live settings struct, changed in place.
     * @defaults The shipped defaults.
     */
    private void function backfillDefaults( required struct target, required struct defaults ) {
        for ( var key in arguments.defaults ) {
            if ( !arguments.target.keyExists( key ) ) {
                arguments.target[ key ] = isStruct( arguments.defaults[ key ] ) || isArray( arguments.defaults[ key ] )
                    ? duplicate( arguments.defaults[ key ] )
                    : arguments.defaults[ key ];
            } else if ( isStruct( arguments.target[ key ] ) && isStruct( arguments.defaults[ key ] ) ) {
                backfillDefaults( arguments.target[ key ], arguments.defaults[ key ] );
            }
        }
    }

}
