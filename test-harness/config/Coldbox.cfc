component {

    /**
     * Configures the harness application.
     */
    function configure() {

        variables.coldbox = {
            appName                 : "loginTwoFactor Module Tester",
            reinitPassword          : "",
            handlersIndexAutoReload : true,
            modulesExternalLocation : [],
            defaultEvent            : "",
            customErrorTemplate     : "/coldbox/system/exceptions/Whoops.cfm",
            handlerCaching          : false,
            eventCaching            : false
        };

        variables.environments = {
            development : "localhost,127\.0\.0\.1"
        };

        variables.modules = {
            include : [],
            exclude : []
        };

        variables.interceptors = [];

        variables.logBox = {
            appenders : {
                files : {
                    class      : "RollingFileAppender",
                    properties : { filename : "tester", filePath : "/#appMapping#/logs" }
                }
            },
            root : { levelmax : "WARN", appenders : "*" },
            warn : [ "coldbox.system" ]
        };

        variables.moduleSettings = {
            cbAuth : { userServiceClass : "UserService" },
            // Mail is kept in memory, never sent. Specs read emailed codes from it.
            cbmailservices : {
                defaultProtocol : "default",
                mailers         : { "default" : { class : "InMemory" } },
                defaults        : { from : "harness@example.com" }
            },
            cblogin : {
                auditService : "MemoryLoginAuditService",
                twoFactor    : { provider : "CompliantProvider" }
            },
            loginTwoFactor : {
                // Memory storage so the harness pages work without a database. The SQL
                // storage specs build their own SqlTwoFactorStorage.
                storage       : "MemoryTwoFactorStorage@loginTwoFactor",
                // A throwaway key for the harness only: generateSecretKey( "AES", 256 ).
                encryptionKey : "q0V1Nn0cQmJ8m2c4mXkq1mE0Jc0l8B7b0cT5V8n9y3U=",
                issuer        : "loginTwoFactor harness",
                // Email goes through the shipped MailSender into cbmailservices' memory
                // mailer. Texts go to CapturingSender, which records them and sends nothing.
                methods       : { email : true, sms : true },
                senders       : { sms : "CapturingSender" }
            }
        };

    }

    /**
     * Loads the module under test from the repo root.
     */
    function afterAspectsLoad( event, interceptData, rc, prc ) {
        controller
            .getModuleService()
            .registerAndActivateModule( moduleName = request.MODULE_NAME, invocationPath = "moduleroot" );

        // Registered after the module, which is what declares the onTwoFactorEnrolled point.
        controller
            .getInterceptorService()
            .registerInterceptor( interceptorClass = "interceptors.EnrolmentSpy", interceptorName = "EnrolmentSpy" );
    }

}
