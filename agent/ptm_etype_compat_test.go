package main

import "testing"

func TestPtmEtypeCompatible(t *testing.T) {
	if !ptmEtypeCompatible("process_create", "process_create_etw") {
		t.Fatal("process_create should match process_create_etw")
	}
	if !ptmEtypeCompatible("file_create", "fim_add") {
		t.Fatal("file_create should match fim_add")
	}
	if ptmEtypeCompatible("process_create", "network_connect") {
		t.Fatal("process_create must not match network_connect")
	}
	if !ptmEtypeCompatible("", "") {
		t.Fatal("empty want/got should match")
	}
}
