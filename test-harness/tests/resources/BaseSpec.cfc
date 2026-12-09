/**
 * Base class for every spec in the harness. ColdBox is loaded once and kept for the request.
 */
component extends="coldbox.system.testing.BaseTestCase" appMapping="/" {

    this.loadColdBox   = true;
    this.unloadColdBox = false;

    // Two throwaway AES-256 keys for specs.
    variables.KEY_A = "q0V1Nn0cQmJ8m2c4mXkq1mE0Jc0l8B7b0cT5V8n9y3U=";
    variables.KEY_B = "3q2+796tvu/erb7v3q2+796tvu/erb7v3q2+796tvu8=";
    // A fixed starting time for specs: 2023-11-14 22:13:20 UTC.
    variables.T0    = 1700000000;

    /**
     * Run before all specs in a bundle.
     */
    function beforeAll() {
        super.beforeAll();
        if ( usesDatabase() ) {
            // Creates the module's tables when they are missing. Safe to run every time.
            queryExecute( fileRead( expandPath( "/loginTwoFactor/install/schema/sqlserver.sql" ) ) );
        }
    }

    /**
     * usesDatabase
     *
     * A bundle that writes to the database overrides this to return true. Its tables are
     * then created when missing, and every spec runs in a transaction that is rolled back,
     * so nothing is left behind. A spec labelled "NoTransaction" is not wrapped and must
     * clean up after itself.
     */
    boolean function usesDatabase() {
        return false;
    }

    /**
     * Rolls back whatever a database spec wrote.
     *
     * @aroundEach
     */
    function wrapInTransaction( spec ) {
        if ( !usesDatabase() || arguments.spec.labels.findNoCase( "NoTransaction" ) ) {
            arguments.spec.body();
            return;
        }

        transaction action="begin" {
            try {
                arguments.spec.body();
            } catch ( any e ) {
                rethrow;
            } finally {
                transaction action="rollback";
            }
        }
    }

    /**
     * buildService
     *
     * Returns a TwoFactorService of its own (not the application's shared one), wired by
     * WireBox and then given the storage, keys and clock a spec wants.
     *
     * The clock is `clock.now`: change that number to move time.
     *
     * @storage      The storage to use.
     * @clock        A struct with a `now` key holding the time in seconds.
     * @key          The current encryption key. Empty means no key.
     * @previousKeys Older encryption keys.
     */
    private any function buildService(
        required any storage,
        required struct clock,
        string key = variables.KEY_A,
        array previousKeys = []
    ) {
        var service = createMock( "loginTwoFactor.models.TwoFactorService" );
        getWireBox().autowire( target = service, targetID = "loginTwoFactor.models.TwoFactorService" );

        var timeSource = arguments.clock;
        service.$( method = "getEpochSeconds", callback = function() {
            return timeSource.now;
        } );

        // A copy, so a spec can change a setting without touching the running application.
        service.setSettings( duplicate( getInstance( "coldbox:moduleSettings:loginTwoFactor" ) ) );
        service.setStorage( arguments.storage );
        service.setCipher( new loginTwoFactor.models.SecretCipher().configure( arguments.key, arguments.previousKeys ) );

        return service;
    }

    /**
     * enrol
     *
     * Sets up an authenticator for a user and returns `{ secret, recoveryCodes }`.
     * The clock is moved on one step afterwards, so the next code is a fresh one.
     *
     * @service The service to use.
     * @user    The user to enrol.
     * @clock   The spec's clock.
     */
    private struct function enrol( required any service, required any user, required struct clock ) {
        var started   = arguments.service.beginEnrolment( arguments.user, "totp" );
        var confirmed = arguments.service.confirmEnrolment( arguments.user, "totp", codeAt( started.secret, arguments.clock.now ) );

        if ( !confirmed.confirmed ) {
            fail( "The spec could not enrol its user." );
        }

        arguments.clock.now += 30;
        return { "secret" : started.secret, "recoveryCodes" : confirmed.recoveryCodes };
    }

    /**
     * capturingSender
     *
     * The harness sender that records codes instead of sending them, reset to a clean state.
     */
    private any function capturingSender() {
        return getInstance( "CapturingSender" ).reset();
    }

    /**
     * enableSentMethods
     *
     * Switches on "sms" and "email" in a service's own settings, both delivered by the
     * capturing sender. Returns the sender, reset.
     *
     * @service The service to change.
     */
    private any function enableSentMethods( required any service ) {
        var settings          = arguments.service.getSettings();
        settings.methods.sms   = true;
        settings.methods.email = true;
        settings.senders       = { "sms" : "CapturingSender", "email" : "CapturingSender" };
        return capturingSender();
    }

    /**
     * enrolSent
     *
     * Sets up "sms" or "email" for a user with the code the capturing sender received, and
     * returns `{ recoveryCodes }`. The clock is then moved past the send window, so the send
     * limit starts fresh and set-up's own send does not count against a spec.
     *
     * @service     The service to use, with enableSentMethods() applied.
     * @user        The user to enrol.
     * @clock       The spec's clock.
     * @methodId    "sms" or "email".
     * @destination The number or address.
     */
    private struct function enrolSent(
        required any service,
        required any user,
        required struct clock,
        string methodId = "sms",
        string destination = "+14155550142"
    ) {
        var started = arguments.service.beginEnrolment( user = arguments.user, methodId = arguments.methodId, destination = arguments.destination );
        if ( !started.sent ) {
            fail( "The spec could not send a set-up code." );
        }

        var confirmed = arguments.service.confirmEnrolment( arguments.user, arguments.methodId, getInstance( "CapturingSender" ).lastCode() );
        if ( !confirmed.confirmed ) {
            fail( "The spec could not enrol its user." );
        }

        arguments.clock.now += arguments.service.getSettings().sendLimit.perMinutes * 60;
        return { "recoveryCodes" : confirmed.recoveryCodes };
    }

    /**
     * plantCode
     *
     * Stores a known code for a sent method straight into the storage, as if it had just been
     * sent, without touching the send count. Returns the code.
     *
     * @storage  The storage.
     * @userId   The user's storage id.
     * @methodId "sms" or "email".
     * @clock    The spec's clock. The code expires ten minutes from now.
     */
    private string function plantCode( required any storage, required string userId, required string methodId, required struct clock ) {
        var code = "246810";
        arguments.storage.saveCode( arguments.userId, arguments.methodId, getInstance( "SentCodes@loginTwoFactor" ).toHash( code ), arguments.clock.now + 600 );
        return code;
    }

    /**
     * purgeFromAppStorage
     *
     * Removes a user from the application's shared memory storage completely, send count
     * included, which deleteUser() keeps on purpose. For specs that run against the
     * application's own service.
     *
     * @user The harness user.
     */
    private void function purgeFromAppStorage( required any user ) {
        var memory = prepareMock( getInstance( "MemoryTwoFactorStorage@loginTwoFactor" ) );
        memory.$getProperty( "users", "variables" ).delete( toString( arguments.user.getId() ) );
    }

    /**
     * lastEmailedCode
     *
     * The 6-digit code in the newest email cbmailservices' memory mailer holds, or "".
     */
    private string function lastEmailedCode() {
        var found = { code : "" };
        getInstance( "MailService@cbmailservices" ).getDefaultMailer().transit.hasMessage( function( mail ) {
            var match = reMatch( "[0-9]{6}", reReplace( mail.body, "<[^>]*>", " ", "all" ) );
            if ( match.len() ) {
                found.code = match[ 1 ];
            }
            return false;
        } );
        return found.code;
    }

    /**
     * codeAt
     *
     * The authenticator code for a secret at a given time.
     *
     * @secret       The Base32 secret.
     * @epochSeconds The time.
     */
    private string function codeAt( required string secret, required numeric epochSeconds ) {
        var totp = getInstance( "Totp@loginTwoFactor" );
        return totp.generateCode( arguments.secret, totp.getStep( arguments.epochSeconds ) );
    }

    /**
     * wrongCodeAt
     *
     * A 6-digit code that is NOT valid at the given time or one step either side.
     *
     * @secret       The Base32 secret.
     * @epochSeconds The time.
     */
    private string function wrongCodeAt( required string secret, required numeric epochSeconds ) {
        var valid = [
            codeAt( arguments.secret, arguments.epochSeconds - 30 ),
            codeAt( arguments.secret, arguments.epochSeconds ),
            codeAt( arguments.secret, arguments.epochSeconds + 30 )
        ];
        var candidates = [ "000000", "111111", "222222", "333333" ];
        for ( var candidate in candidates ) {
            if ( !valid.find( candidate ) ) {
                return candidate;
            }
        }
        return "444444";
    }

    /**
     * harnessUser
     *
     * Returns one of the harness users by email address.
     *
     * @emailAddress The user's email address.
     */
    private any function harnessUser( string emailAddress = "twofactor@domain.com" ) {
        return getInstance( "UserService" ).retrieveUserByUsername( arguments.emailAddress );
    }

    /**
     * enrolmentSpy
     *
     * The harness interceptor that records onTwoFactorEnrolled, reset to a clean state.
     */
    private any function enrolmentSpy() {
        var spy = getController().getInterceptorService().getInterceptor( "EnrolmentSpy" );
        spy.calls   = [];
        spy.failing = false;
        return spy;
    }

}
