# Recording of the README's demo GIF. Run it with: make gif
Output docs/img/demo.gif

Require lazypivpn

Set FontSize 18
Set Width 1300
Set Height 800
Set Padding 16
Set Framerate 15
Set TypingSpeed 70ms
Set Theme "Catppuccin Mocha"

Hide
Type "clear && lazypivpn --demo"
Enter
Sleep 1500ms
Show
Sleep 2s

# Add a profile that may reach Jellyfin and nothing else.
Type "l"
Sleep 1s
Type "dads-tv"
Tab 5
Sleep 300ms
Type "192.0.2.20"
Tab
Type "tcp"
Tab
Type "8096"
Tab
Type "jellyfin"
Sleep 2s

# Preview of every step, then apply.
Enter
Sleep 3s
Enter
Sleep 2s
Escape
Sleep 800ms

# Show the new profile's access.
Down@200ms 4
Sleep 4s
