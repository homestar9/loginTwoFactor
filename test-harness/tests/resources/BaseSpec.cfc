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
