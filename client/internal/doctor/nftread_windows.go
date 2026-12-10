package doctor

import "errors"

// readNFTFile：Windows 上没有 nft。
func readNFTFile(int) func(string) ([]byte, error) {
	return func(string) ([]byte, error) { return nil, errors.New("Windows 上没有 nft") }
}
