//go:build windows

package main

import "testing"

func TestScaGuestAccountDisabled(t *testing.T) {
	enDisabled := `User name                    Guest
Account active               No
Account expires              Never
The command completed successfully.`
	enEnabled := `User name                    Guest
Account active               Yes
The command completed successfully.`
	zhDisabled := `用户名                 Guest
帐户启用               No
帐户到期               从不`
	zhDisabled2 := `用户名                 Guest
账户启用               否`
	oldStyle := `Guest account is disabled`
	if !scaGuestAccountDisabled(enDisabled) {
		t.Fatal("EN Account active No should pass (disabled)")
	}
	if scaGuestAccountDisabled(enEnabled) {
		t.Fatal("EN Account active Yes should fail (enabled)")
	}
	if !scaGuestAccountDisabled(zhDisabled) {
		t.Fatal("ZH 帐户启用 No should pass")
	}
	if !scaGuestAccountDisabled(zhDisabled2) {
		t.Fatal("ZH 账户启用 否 should pass")
	}
	if !scaGuestAccountDisabled(oldStyle) {
		t.Fatal("disabled keyword should pass")
	}
	if scaGuestAccountDisabled("") {
		t.Fatal("empty should not pass")
	}
}

func TestScaDefenderServiceRunning(t *testing.T) {
	running := `SERVICE_NAME: WinDefend
        STATE              : 4  RUNNING
`
	stopped := `SERVICE_NAME: WinDefend
        STATE              : 1  STOPPED
`
	if !scaDefenderServiceRunning(running) {
		t.Fatal("RUNNING should pass")
	}
	if scaDefenderServiceRunning(stopped) {
		t.Fatal("STOPPED should fail")
	}
	if !scaDefenderServiceRunning("STATE              : 4") {
		t.Fatal("STATE : 4 should pass")
	}
}
