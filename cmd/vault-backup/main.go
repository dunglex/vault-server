package main

import (
	"errors"
	"fmt"
	"os"
)

func main() {
	// Get arguments from command line or environment variables
	arguments, err := parseArguments()
	if errors.Is(err, errHelpRequested) {
		return
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "vault-backup failed: %v\n", err)
		os.Exit(2)
	}

	// Connect to Vault
	client, err := connectToVault(arguments)
	if err != nil {
		fmt.Fprintf(os.Stderr, "vault-backup failed: %v\n", err)
		os.Exit(1)
	}

	if arguments.RestoreMode {
		// Restore secrets from backup files to Vault
		err = restoreSecrets(client, arguments)
	} else {
		// Backup secrets from Vault
		err = backupSecrets(client, arguments)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "vault-backup failed: %v\n", err)
		os.Exit(1)
	}
}
