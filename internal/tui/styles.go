package tui

import "github.com/charmbracelet/lipgloss"

var (
	green  = lipgloss.Color("2")
	yellow = lipgloss.Color("3")
	red    = lipgloss.Color("1")
	gray   = lipgloss.Color("8")

	styConnected = lipgloss.NewStyle().Foreground(green)
	styDim       = lipgloss.NewStyle().Foreground(gray)
	styLimited   = lipgloss.NewStyle().Foreground(yellow)
	styWarn      = lipgloss.NewStyle().Foreground(yellow)
	styErr       = lipgloss.NewStyle().Foreground(red)
	styInfo      = lipgloss.NewStyle().Foreground(lipgloss.Color("6"))
	styBold      = lipgloss.NewStyle().Bold(true)
	styKey       = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("6"))
	styLabel     = lipgloss.NewStyle().Foreground(gray)

	borderFocused = lipgloss.NewStyle().Foreground(green)
	borderIdle    = lipgloss.NewStyle().Foreground(gray)
)
