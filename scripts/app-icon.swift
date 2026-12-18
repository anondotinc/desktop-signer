// Rebuild from the repository root on macOS with swift scripts/app-icon.swift.
// Each size is drawn from geometry. The 5×5 mark matches src/review_ui.rs.
import CoreGraphics
import Foundation
import ImageIO

func color(_ rgb: Int, _ alpha: CGFloat = 1) -> CGColor {
    let channels = [16, 8, 0].map { CGFloat((rgb >> $0) & 255) / 255 }
    return CGColor(colorSpace: space, components: channels + [alpha])!
}

let space = CGColorSpace(name: CGColorSpace.sRGB)!
let mark = [".###.", "#####", ".#.#.", ".##.#", "..##."]

func render(_ pixels: Int) -> Data {
    let g = CGContext(data: nil, width: pixels, height: pixels, bitsPerComponent: 8,
                      bytesPerRow: 0, space: space, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    let scale = CGFloat(pixels) / 1024
    g.translateBy(x: 0, y: CGFloat(pixels))
    g.scaleBy(x: scale, y: -scale)
    let small = pixels < 64

    func tile(_ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat,
              _ radius: CGFloat, _ colors: [Int]) {
        let rect = CGRect(x: x, y: y, width: w, height: h)
        let shape = CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)
        let gradient = CGGradient(colorsSpace: space, colors: colors.map { color($0) } as CFArray,
                                  locations: nil)!
        g.saveGState()
        g.addPath(shape)
        g.clip()
        g.drawLinearGradient(gradient, start: CGPoint(x: x, y: y),
                             end: CGPoint(x: x + w * 0.2, y: y + h),
                             options: [.drawsAfterEndLocation])
        g.restoreGState()
    }

    // Orange steel case and inset graphite door.
    if !small {
        g.saveGState()
        g.setShadow(offset: CGSize(width: 0, height: -15 * scale), blur: 24 * scale,
                    color: color(0x3b1308, 0.34))
        g.setFillColor(color(0x9c341d))
        g.addPath(CGPath(roundedRect: CGRect(x: 104, y: 108, width: 816, height: 816),
                         cornerWidth: 184, cornerHeight: 184, transform: nil))
        g.fillPath()
        g.restoreGState()
    }
    tile(100, 100, 824, 824, 184, [0xffbb78, 0xee4e20, 0x932918])
    tile(100, 96, 824, 800, 184, [0xffdc9d, 0xff8b4c, 0xfe5e2d])
    tile(109, 106, 806, 784, 175, [0xff9f55, 0xfd6131, 0xf1461d])
    tile(163, 160, 698, 682, 135, [0x792516, 0xa23615, 0xffb069])
    tile(172, 168, 680, 660, 127, [0x140e0c, 0x462e23, 0x100b0b])
    tile(184, 180, 656, 620, 116, [0x806253, 0x372720, 0x5b4134])
    tile(190, 190, 644, 604, 109, [0x49362d, 0x2e211c, 0x1b1413])
    if pixels >= 32 {
        for y: CGFloat in [290, 586] {
            tile(142, y, 78, 128, 25, [0x842914, 0x5a2315])
            tile(143, y, 76, 114, 23, [0xffcd83, 0xff783b, 0xbb3518])
            tile(149, y+5, 64, 98, 18, [0xffab59, 0xfc5c27])
        }
    }

    // Snap the mark to the actual pixel grid, including at taskbar sizes.
    let cell = max(1, (448 * scale / 5).rounded())
    let origin = CGPoint(x: ((CGFloat(pixels) - 5 * cell) / 2).rounded() / scale,
                         y: (492 * scale - 2.5 * cell).rounded() / scale)
    let path = CGMutablePath()
    for (y, row) in mark.enumerated() {
        for (x, bit) in row.enumerated() where bit == "#" {
            let edge = cell / scale
            path.addRect(CGRect(x: origin.x + CGFloat(x) * edge, y: origin.y + CGFloat(y) * edge,
                                width: edge, height: edge))
        }
    }
    if !small {
        g.saveGState()
        g.translateBy(x: 0, y: 16)
        g.setShadow(offset: CGSize(width: 0, height: -6 * scale), blur: 12 * scale,
                    color: color(0x000000, 0.5))
        g.setFillColor(color(0xa73114))
        g.addPath(path)
        g.fillPath()
        g.restoreGState()
    }
    g.addPath(path)
    g.clip()
    tile(0, 0, 1024, 1024, 0, [0xffbf6e, 0xff7439, 0xfd5427, 0xeb3f1a])
    let data = NSMutableData()
    let out = CGImageDestinationCreateWithData(data, "public.png" as CFString, 1, nil)!
    CGImageDestinationAddImage(out, g.makeImage()!, nil)
    precondition(CGImageDestinationFinalize(out))
    return data as Data
}

let fs = FileManager.default
let folder = URL(fileURLWithPath: "assets/icon", isDirectory: true)
try fs.createDirectory(at: folder, withIntermediateDirectories: true)
let base = folder.appendingPathComponent("AnonDesktopSigner")
let iconset = fs.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".iconset")
try fs.createDirectory(at: iconset, withIntermediateDirectories: false)
defer { try? fs.removeItem(at: iconset) }
let images = Dictionary(uniqueKeysWithValues: [16,24,32,48,64,128,256,512,1024].map { ($0, render($0)) })
try images[512]!.write(to: base.appendingPathExtension("png"))
for size in [16, 32, 128, 256, 512] {
    let stem = "icon_\(size)x\(size)"
    try images[size]!.write(to: iconset.appendingPathComponent(stem + ".png"))
    try images[size * 2]!.write(to: iconset.appendingPathComponent(stem + "@2x.png"))
}
let tool = Process()
tool.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
tool.arguments = ["-c", "icns", iconset.path, "-o", base.appendingPathExtension("icns").path]
try tool.run()
tool.waitUntilExit()
precondition(tool.terminationStatus == 0)

// Windows ICO directory followed by each PNG in ascending size.
let sizes = [16, 24, 32, 48, 64, 128, 256]
var ico = Data([0, 0, 1, 0, UInt8(sizes.count), 0])
var offset = 6 + sizes.count * 16
for size in sizes {
    let side = UInt8(truncatingIfNeeded: size)
    ico.append(contentsOf: [side, side, 0, 0, 1, 0, 32, 0])
    let count = images[size]!.count
    for field in [count, offset] {
        withUnsafeBytes(of: UInt32(field).littleEndian) { ico.append(contentsOf: $0) }
    }
    offset += count
}
for size in sizes { ico.append(images[size]!) }
try ico.write(to: base.appendingPathExtension("ico"))
