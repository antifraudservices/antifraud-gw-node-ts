import Darwin
import Foundation
import ImageIO
import Vision

enum InvalidFace: Error {
    case unreadable
}

func readFace(_ path: String) throws -> String {
    let descriptor = Darwin.open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW)
    guard descriptor >= 0 else { throw InvalidFace.unreadable }
    let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
    defer { try? file.close() }

    var info = stat()
    guard fstat(descriptor, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
          info.st_size > 0, info.st_size <= 16 * 1024 * 1024,
          let bytes = try file.read(upToCount: Int(info.st_size) + 1), bytes.count == info.st_size,
          let source = CGImageSourceCreateWithData(bytes as CFData, nil),
          CGImageSourceGetCount(source) == 1,
          let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
          let width = properties[kCGImagePropertyPixelWidth] as? Int,
          let height = properties[kCGImagePropertyPixelHeight] as? Int,
          width > 0, height > 0, width <= 50_000_000 / height,
          let image = CGImageSourceCreateImageAtIndex(source, 0, nil) else {
        throw InvalidFace.unreadable
    }

    let orientation = (properties[kCGImagePropertyOrientation] as? UInt32)
        .flatMap(CGImagePropertyOrientation.init(rawValue:)) ?? .up
    let request = VNDetectBarcodesRequest()
    request.symbologies = [.qr]
    try VNImageRequestHandler(cgImage: image, orientation: orientation, options: [:]).perform([request])
    guard let results = request.results, results.count == 1, let payload = results[0].payloadStringValue else {
        throw InvalidFace.unreadable
    }
    return payload
}

do {
    let results = try CommandLine.arguments.dropFirst().map(readFace)
    // Vision may write its own diagnostics on standard output.
    try FileHandle(fileDescriptor: 3, closeOnDealloc: false).write(contentsOf: JSONEncoder().encode(results))
} catch {
    exit(EXIT_FAILURE)
}
