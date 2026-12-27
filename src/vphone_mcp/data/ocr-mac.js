// Reads the text in one image with macOS' own Vision framework, and prints it as JSON.
// Positions are fractions of the image, from its top left corner. Nothing leaves this computer.
// Not tried on a real Mac yet.
ObjC.import("Foundation");
ObjC.import("Vision");

function run(argv) {
  const request = $.VNRecognizeTextRequest.alloc.init;
  request.recognitionLevel = 0; // accurate
  request.usesLanguageCorrection = false;
  const url = $.NSURL.fileURLWithPath(argv[0]);
  const handler = $.VNImageRequestHandler.alloc.initWithURLOptions(url, $.NSDictionary.dictionary);
  if (!handler.performRequestsError($.NSArray.arrayWithObject(request), null)) {
    return JSON.stringify({ error: "recognition failed" });
  }
  const lines = [];
  const found = request.results;
  for (let i = 0; i < Number(found.count); i++) {
    const row = found.objectAtIndex(i);
    const best = row.topCandidates(1);
    if (Number(best.count) === 0) continue;
    const box = row.boundingBox;
    lines.push({
      text: ObjC.unwrap(best.objectAtIndex(0).string),
      x: box.origin.x,
      // Vision counts from the bottom.
      y: 1 - box.origin.y - box.size.height,
      width: box.size.width,
      height: box.size.height,
    });
  }
  return JSON.stringify({ language: "en-US", lines: lines });
}
