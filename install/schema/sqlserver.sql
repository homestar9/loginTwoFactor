-- loginTwoFactor tables for Microsoft SQL Server.
-- Safe to run more than once: each table is created only when it is missing.
-- If you change the `tablePrefix` setting, change the three table names here to match.
-- All times are whole seconds since 1970-01-01 UTC. 0 means "not set".

IF OBJECT_ID( N'twoFactorUser', N'U' ) IS NULL
BEGIN
    -- One row per user who has started or finished setting up two-factor.
    CREATE TABLE twoFactorUser (
        userId      VARCHAR(100) NOT NULL,
        failedCount INT          NOT NULL CONSTRAINT DF_twoFactorUser_failedCount DEFAULT 0, -- wrong codes since the last correct one
        lockedUntil BIGINT       NOT NULL CONSTRAINT DF_twoFactorUser_lockedUntil DEFAULT 0, -- the user is locked until this time
        CONSTRAINT PK_twoFactorUser PRIMARY KEY ( userId )
    );
END;

IF OBJECT_ID( N'twoFactorMethod', N'U' ) IS NULL
BEGIN
    -- One row per method a user has. confirmedAt = 0 means set-up was started but not finished.
    CREATE TABLE twoFactorMethod (
        userId      VARCHAR(100) NOT NULL,
        methodId    VARCHAR(50)  NOT NULL,
        secret      VARCHAR(512) NULL,     -- the encrypted authenticator secret
        keyLabel    VARCHAR(16)  NULL,     -- which encryption key encrypted it
        lastStep    BIGINT       NOT NULL CONSTRAINT DF_twoFactorMethod_lastStep DEFAULT 0,    -- the last 30-second step accepted, so a code works once
        confirmedAt BIGINT       NOT NULL CONSTRAINT DF_twoFactorMethod_confirmedAt DEFAULT 0,
        createdAt   BIGINT       NOT NULL,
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
