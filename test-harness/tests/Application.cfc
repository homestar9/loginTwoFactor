/**
 * The application the test runner uses.
 */
component {

    request.MODULE_NAME = "loginTwoFactor";
    request.MODULE_PATH = "loginTwoFactor";

    this.name               = "loginTwoFactor-tests";
    this.sessionManagement  = true;
    this.sessionTimeout     = createTimeSpan( 0, 0, 15, 0 );
    this.applicationTimeout = createTimeSpan( 0, 0, 15, 0 );
    this.setClientCookies   = true;

    harnessDatabase = createObject( "java", "java.lang.System" ).getenv( "DB_DATABASE" );
    this.datasource = isNull( harnessDatabase ) || !len( harnessDatabase ) ? "coollogin" : harnessDatabase;

    this.mappings[ "/tests" ] = getDirectoryFromPath( getCurrentTemplatePath() );

    rootPath = reReplaceNoCase( this.mappings[ "/tests" ], "tests(\\|/)", "" );
    this.mappings[ "/root" ] = rootPath;

    moduleRootPath = reReplaceNoCase( rootPath, "#request.MODULE_PATH#(\\|/)test-harness(\\|/)", "" );
    this.mappings[ "/moduleroot" ]            = moduleRootPath;
    this.mappings[ "/#request.MODULE_NAME#" ] = moduleRootPath & "#request.MODULE_PATH#";
    this.mappings[ "/cblogin" ]               = rootPath & "modules/cblogin";

    function onRequestStart( required targetPage ) {
        setting requestTimeout="9999";
        request.coldBoxVirtualApp = new coldbox.system.testing.VirtualApp( appMapping = "/root" );

        if ( getBaseTemplatePath().replace( expandPath( "/tests" ), "" ).reFindNoCase( "(runner|specs)" ) ) {
            request.coldBoxVirtualApp.startup();
        }

        if ( structKeyExists( url, "fwreinit" ) ) {
            if ( structKeyExists( server, "lucee" ) ) {
                pagePoolClear();
            }
            request.coldBoxVirtualApp.restart();
        }

        return true;
    }

    public void function onRequestEnd( required targetPage ) {
        if ( request.keyExists( "coldBoxVirtualApp" ) ) {
            request.coldBoxVirtualApp.shutdown();
        }
    }

}
