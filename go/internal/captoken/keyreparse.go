package captoken

import "errors"

// fileAttributeReparsePoint is FILE_ATTRIBUTE_REPARSE_POINT: the file is a
// symlink, a junction or another reparse point (Windows).
const fileAttributeReparsePoint = 0x400

var errReparsePoint = errors.New("is a symbolic link or junction (a reparse point), not the key file")

// reparseRefusal refuses the attributes of a reparse point.
func reparseRefusal(attrs uint32) error {
	if attrs&fileAttributeReparsePoint != 0 {
		return errReparsePoint
	}
	return nil
}
