//go:build !linux

package main

// collect — на других ОС агент в этой версии передаёт только heartbeat (сведения об узле и связь).
func collect() []sample { return nil }
