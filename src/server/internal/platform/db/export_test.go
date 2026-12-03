package db

// MigrateFS is Migrate over the migrations at the root of fsys instead of the
// embedded ones, so a test can feed a set of its own.
var MigrateFS = migrate

// RestoreForeignKeys is restoreForeignKeys, so a test can leave a connection
// where foreign keys cannot come back on.
var RestoreForeignKeys = restoreForeignKeys
