/**
 * The test harness application: a small ColdBox app that loads `cblogin` (installed under
 * modules/) and the loginTwoFactor module from the repo root.
 */
component {

    // The module under test.
    request.MODULE_NAME = "loginTwoFactor";

    this.name              = "loginTwoFactor-harness";
    this.sessionManagement = true;
    this.sessionTimeout    = createTimeSpan( 0, 0, 15, 0 );
    this.setClientCookies  = true;

    // The datasource is defined in .cfconfig.json from the .env values and is named after the database.
    harnessDatabase = createObject( "java", "java.lang.System" ).getenv( "DB_DATABASE" );
    this.datasource = isNull( harnessDatabase ) || !len( harnessDatabase ) ? "coollogin" : harnessDatabase;

    COLDBOX_APP_ROOT_PATH = getDirectoryFromPath( getCurrentTemplatePath() );
    COLDBOX_APP_MAPPING   = "";
    COLDBOX_CONFIG_FILE   = "";
    COLDBOX_APP_KEY       = "";

    this.mappings[ "/root" ] = COLDBOX_APP_ROOT_PATH;

    // /moduleroot is the folder that holds the repo, so ColdBox finds the module as
    // moduleroot.loginTwoFactor. The repo folder must therefore be named loginTwoFactor.
    moduleRootPath = reReplaceNoCase( this.mappings[ "/root" ], "#request.MODULE_NAME#(\\|/)test-harness(\\|/)", "" );
    modulePath     = reReplaceNoCase( this.mappings[ "/root" ], "test-harness(\\|/)", "" );

    this.mappings[ "/moduleroot" ]             = moduleRootPath;
    this.mappings[ "/#request.MODULE_NAME#" ]  = modulePath;
    this.mappings[ "/cblogin" ]                = COLDBOX_APP_ROOT_PATH & "modules/cblogin";

    public boolean function onApplicationStart() {
        application.cbBootstrap = new coldbox.system.Bootstrap( COLDBOX_CONFIG_FILE, COLDBOX_APP_ROOT_PATH, COLDBOX_APP_KEY, COLDBOX_APP_MAPPING );
        application.cbBootstrap.loadColdbox();
        return true;
    }

    public boolean function onRequestStart( string targetPage ) {
        if ( url.keyExists( "fwreinit" ) && server.keyExists( "lucee" ) ) {
            pagePoolClear();
        }
        application.cbBootstrap.onRequestStart( arguments.targetPage );
        return true;
    }

    public void function onSessionStart() {
        application.cbBootStrap.onSessionStart();
    }

    public void function onSessionEnd( struct sessionScope, struct appScope ) {
        arguments.appScope.cbBootStrap.onSessionEnd( argumentCollection = arguments );
    }

    public boolean function onMissingTemplate( template ) {
        return application.cbBootstrap.onMissingTemplate( argumentCollection = arguments );
    }

}
