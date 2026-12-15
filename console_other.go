//go:build !windows

package main

func initConsole() {}

func restoreConsole() {}

func hideConsole() {}

func deleteOnReboot(string) {}
