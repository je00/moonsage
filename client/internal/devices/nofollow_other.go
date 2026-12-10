//go:build !unix

package devices

// noFollow：没有 O_NOFOLLOW 的平台不加。
const noFollow = 0
