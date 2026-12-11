-- loginTwoFactor tables for Microsoft SQL Server.
-- Safe to run more than once: each table is created only when it is missing, and each column
-- added since 0.x is added only when it is missing. Run it again to upgrade, BEFORE deploying
-- the new version of the module.
-- If you change the `tablePrefix` setting, change the three table names here to match.
-- All times are whole seconds since 1970-01-01 UTC. 0 means "not set".

IF OBJECT_ID( N'twoFactorUser', N'U' ) IS NULL
BEGIN
    -- One row per user who has ever started setting up two-factor.
    CREATE TABLE twoFactorUser (
        userId          VARCHAR(100) NOT NULL,
        failedCount     INT          NOT NULL CONSTRAINT DF_twoFactorUser_failedCount DEFAULT 0,     -- wrong codes since the last correct one
        lockedUntil     BIGINT       NOT NULL CONSTRAINT DF_twoFactorUser_lockedUntil DEFAULT 0,     -- the user is locked until this time
        sendCount       INT          NOT NULL CONSTRAINT DF_twoFactorUser_sendCount DEFAULT 0,       -- codes sent in the current window
        sendWindowStart BIGINT       NOT NULL CONSTRAINT DF_twoFactorUser_sendWindowStart DEFAULT 0, -- when the current send window began
        CONSTRAINT PK_twoFactorUser PRIMARY KEY ( userId )
    );
END;

IF OBJECT_ID( N'twoFactorMethod', N'U' ) IS NULL
BEGIN
    -- One row per method a user has. confirmedAt = 0 means set-up was started but not finished.
    CREATE TABLE twoFactorMethod (
        userId        VARCHAR(100)  NOT NULL,
        methodId      VARCHAR(50)   NOT NULL,
        secret        VARCHAR(512)  NULL,     -- the encrypted authenticator secret
        keyLabel      VARCHAR(16)   NULL,     -- which encryption key encrypted it
        lastStep      BIGINT        NOT NULL CONSTRAINT DF_twoFactorMethod_lastStep DEFAULT 0,    -- the last 30-second step accepted, so a code works once
        confirmedAt   BIGINT        NOT NULL CONSTRAINT DF_twoFactorMethod_confirmedAt DEFAULT 0,
        createdAt     BIGINT        NOT NULL,
        destination   NVARCHAR(320) NULL,     -- the email address or phone number a code is sent to
        codeHash      VARCHAR(64)   NULL,     -- SHA-256 of the code last sent, until it is used
        codeExpiresAt BIGINT        NOT NULL CONSTRAINT DF_twoFactorMethod_codeExpiresAt DEFAULT 0,
        -- A replacement waiting to be confirmed. The confirmed values above keep working until it is.
        pendingSecret        VARCHAR(512)  NULL,  -- the new encrypted authenticator secret
        pendingKeyLabel      VARCHAR(16)   NULL,  -- which encryption key encrypted it
        pendingDestination   NVARCHAR(320) NULL,  -- the new email address or phone number
        pendingCodeHash      VARCHAR(64)   NULL,  -- SHA-256 of the code sent to the new destination
        pendingCodeExpiresAt BIGINT        NOT NULL CONSTRAINT DF_twoFactorMethod_pendingCodeExpiresAt DEFAULT 0,
        CONSTRAINT PK_twoFactorMethod PRIMARY KEY ( userId, methodId )
    );
END;

IF OBJECT_ID( N'twoFactorRecoveryCode', N'U' ) IS NULL
BEGIN
    -- One row per recovery code. Only the SHA-256 hash of the code is stored.
    CREATE TABLE twoFactorRecoveryCode (
        userId    VARCHAR(100) NOT NULL,
        codeHash  VARCHAR(64)  NOT NULL,
        createdAt BIGINT       NOT NULL,
        usedAt    BIGINT       NOT NULL CONSTRAINT DF_twoFactorRecoveryCode_usedAt DEFAULT 0, -- 0 until the code is used
        CONSTRAINT PK_twoFactorRecoveryCode PRIMARY KEY ( userId, codeHash )
    );
END;

-- Upgrade from 0.2 or earlier: the columns added in 0.3.0 for emailed and texted codes.

IF COL_LENGTH( N'twoFactorUser', N'sendCount' ) IS NULL
    ALTER TABLE twoFactorUser ADD sendCount INT NOT NULL CONSTRAINT DF_twoFactorUser_sendCount DEFAULT 0;

IF COL_LENGTH( N'twoFactorUser', N'sendWindowStart' ) IS NULL
    ALTER TABLE twoFactorUser ADD sendWindowStart BIGINT NOT NULL CONSTRAINT DF_twoFactorUser_sendWindowStart DEFAULT 0;

IF COL_LENGTH( N'twoFactorMethod', N'destination' ) IS NULL
    ALTER TABLE twoFactorMethod ADD destination NVARCHAR(320) NULL;

IF COL_LENGTH( N'twoFactorMethod', N'codeHash' ) IS NULL
    ALTER TABLE twoFactorMethod ADD codeHash VARCHAR(64) NULL;

IF COL_LENGTH( N'twoFactorMethod', N'codeExpiresAt' ) IS NULL
    ALTER TABLE twoFactorMethod ADD codeExpiresAt BIGINT NOT NULL CONSTRAINT DF_twoFactorMethod_codeExpiresAt DEFAULT 0;

-- Upgrade from 0.3: the columns added for replacing a confirmed method.

IF COL_LENGTH( N'twoFactorMethod', N'pendingSecret' ) IS NULL
    ALTER TABLE twoFactorMethod ADD pendingSecret VARCHAR(512) NULL;

IF COL_LENGTH( N'twoFactorMethod', N'pendingKeyLabel' ) IS NULL
    ALTER TABLE twoFactorMethod ADD pendingKeyLabel VARCHAR(16) NULL;

IF COL_LENGTH( N'twoFactorMethod', N'pendingDestination' ) IS NULL
    ALTER TABLE twoFactorMethod ADD pendingDestination NVARCHAR(320) NULL;

IF COL_LENGTH( N'twoFactorMethod', N'pendingCodeHash' ) IS NULL
    ALTER TABLE twoFactorMethod ADD pendingCodeHash VARCHAR(64) NULL;

IF COL_LENGTH( N'twoFactorMethod', N'pendingCodeExpiresAt' ) IS NULL
    ALTER TABLE twoFactorMethod ADD pendingCodeExpiresAt BIGINT NOT NULL CONSTRAINT DF_twoFactorMethod_pendingCodeExpiresAt DEFAULT 0;
