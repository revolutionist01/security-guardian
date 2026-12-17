#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>

// The page can request a picker, never supply a path or a shell command.
@interface Guardian : NSObject <NSApplicationDelegate, WKScriptMessageHandler, WKNavigationDelegate>
@property(strong) NSWindow *window;
@property(strong) WKWebView *web;
@property(copy) NSString *resources, *state, *target;
@property BOOL busy;
@end

@implementation Guardian
- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)app { return YES; }
- (void)applicationDidFinishLaunching:(NSNotification *)note {
    NSBundle *bundle = NSBundle.mainBundle;
    self.resources = bundle.resourcePath;
    self.state = [bundle.bundlePath.stringByDeletingLastPathComponent stringByAppendingPathComponent:@".local/guardian"];
    self.target = [self.resources stringByAppendingPathComponent:@"samples"];
    NSMenu *menu = [NSMenu new];
    NSMenu *appMenu = [NSMenu new];
    [appMenu addItemWithTitle:@"Quit Security Guardian" action:@selector(terminate:) keyEquivalent:@"q"];
    [menu addItemWithTitle:@"Security Guardian" action:nil keyEquivalent:@""].submenu = appMenu;
    NSMenu *edit = [[NSMenu alloc] initWithTitle:@"Edit"];
    for (NSString *title in @[@"Cut", @"Copy", @"Paste", @"Select All"]) {
        NSDictionary *keys = @{@"Cut":@"x", @"Copy":@"c", @"Paste":@"v", @"Select All":@"a"};
        NSString *action = [title isEqual:@"Select All"] ? @"selectAll:" : [title.lowercaseString stringByAppendingString:@":"];
        [edit addItemWithTitle:title action:NSSelectorFromString(action) keyEquivalent:keys[title]];
    }
    [menu addItemWithTitle:@"Edit" action:nil keyEquivalent:@""].submenu = edit;
    NSApp.mainMenu = menu;
    NSRect screen = NSScreen.mainScreen.visibleFrame;
    NSRect frame = NSMakeRect(0,0,MIN(1120,screen.size.width-32),MIN(875,screen.size.height-58));
    self.window = [[NSWindow alloc] initWithContentRect:frame styleMask:NSWindowStyleMaskTitled |
        NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable
        backing:NSBackingStoreBuffered defer:NO];
    self.window.releasedWhenClosed = NO;
    self.window.title = @"Security Guardian";
    self.window.contentMinSize = NSMakeSize(805,570);
    WKWebViewConfiguration *config = [WKWebViewConfiguration new];
    config.websiteDataStore = WKWebsiteDataStore.nonPersistentDataStore;
    [config.userContentController addScriptMessageHandler:self name:@"guardian"];
    self.web = [[WKWebView alloc] initWithFrame:frame configuration:config];
    self.web.navigationDelegate = self;
    self.window.contentView = self.web;
    [self.window center];
    [self.window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
    NSString *page = [NSString stringWithContentsOfFile:[self.resources stringByAppendingPathComponent:@"scanner.html"]
        encoding:NSUTF8StringEncoding error:nil];
    [self.web loadHTMLString:page baseURL:nil];
}
- (void)webView:(WKWebView *)web decidePolicyForNavigationAction:(WKNavigationAction *)action
 decisionHandler:(void (^)(WKNavigationActionPolicy))decide {
    NSString *url = action.request.URL.absoluteString;
    decide(([url isEqual:@"about:blank"] || [url isEqual:@"about:srcdoc"]) ?
        WKNavigationActionPolicyAllow : WKNavigationActionPolicyCancel);
}
- (void)send:(NSDictionary *)payload {
    [self.web callAsyncJavaScript:@"window.receive(payload)" arguments:@{@"payload":payload}
        inFrame:nil inContentWorld:WKContentWorld.pageWorld completionHandler:nil];
}
- (void)select:(NSString *)kind {
    if ([kind isEqual:@"demo"]) {
        self.target = [self.resources stringByAppendingPathComponent:@"samples"];
        [self send:@{@"kind":kind}];
        return;
    }
    NSOpenPanel *panel = NSOpenPanel.openPanel;
    panel.canChooseDirectories = [kind isEqual:@"folder"];
    panel.canChooseFiles = !panel.canChooseDirectories;
    panel.resolvesAliases = NO;
    panel.prompt = @"Choose";
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse result) {
        if (result != NSModalResponseOK || !panel.URL.isFileURL) return;
        self.target = panel.URL.path;
        [self send:@{@"kind":kind, @"name":panel.URL.lastPathComponent ?: self.target}];
    }];
}
// Read stdout while the child runs. Scan exit bits encode hits and incomplete coverage.
- (NSData *)run:(NSArray *)args error:(NSString **)failure {
    NSTask *task = [NSTask new];
    task.executableURL = [NSURL fileURLWithPath:[self.resources stringByAppendingPathComponent:@"sg-worker"]];
    task.arguments = [@[self.state] arrayByAddingObjectsFromArray:args];
    NSPipe *out = [NSPipe pipe], *err = [NSPipe pipe];
    task.standardOutput = out;
    task.standardError = err;
    NSError *error = nil;
    if (![task launchAndReturnError:&error]) { *failure = error.localizedDescription; return nil; }
    NSData *data = [out.fileHandleForReading readDataToEndOfFile];
    NSData *diagnostics = [err.fileHandleForReading readDataToEndOfFile];
    [task waitUntilExit];
    int limit = [args.firstObject isEqual:@"scan"] ? 3 : 0;
    if (task.terminationReason != NSTaskTerminationReasonExit || task.terminationStatus > limit || !data.length) {
        NSString *reason = [[NSString alloc] initWithData:diagnostics encoding:NSUTF8StringEncoding];
        *failure = reason.length ? reason : @"The scanner stopped before completing the job.";
        return nil;
    }
    return data;
}
- (NSDictionary *)perform:(NSString *)action job:(NSNumber *)job target:(NSString *)target {
    NSString *error = nil;
    NSError *fileError = nil;
    if (![NSFileManager.defaultManager createDirectoryAtPath:self.state.stringByDeletingLastPathComponent
            withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:&fileError])
        return @{@"error":fileError.localizedDescription};
    if ([action isEqual:@"scan"]) {
        NSString *pack = [self.resources stringByAppendingPathComponent:@"fixtures"];
        if (![self run:@[@"init-demo"] error:&error] || ![self run:@[@"activate",pack] error:&error])
            return @{@"error":error};
        NSData *data = [self run:@[@"scan",target] error:&error];
        if (!data) return @{@"error":error};
        job = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil][@"job_id"];
        if (!job.longLongValue) return @{@"error":@"The scanner returned no job number."};
    }
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    if (job) {
        NSData *data = [self run:@[@"report",job.stringValue,@"--html"] error:&error];
        if (!data) return @{@"error":error};
        if ([action isEqual:@"export"]) {
            NSString *name = [NSString stringWithFormat:@"Scan-%@-%@.html",job,NSUUID.UUID.UUIDString];
            NSURL *url = [NSURL fileURLWithPath:[self.state stringByAppendingPathComponent:name]];
            if (![data writeToURL:url options:NSDataWritingWithoutOverwriting error:&fileError])
                return @{@"error":fileError.localizedDescription};
            return @{@"open":url};
        }
        NSString *html = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (!html.length) return @{@"error":@"The saved report is invalid."};
        result[@"html"] = html;
        result[@"job"] = job;
        result[@"historyView"] = @([action isEqual:@"show"]);
    }
    NSData *history = [self run:@[@"history"] error:&error];
    if (!history) return @{@"error":error};
    NSArray *jobs = [NSJSONSerialization JSONObjectWithData:history options:0 error:nil][@"jobs"];
    if (!jobs) return @{@"error":@"Cannot read the scan history."};
    result[@"jobs"] = jobs;
    return result;
}
- (void)userContentController:(WKUserContentController *)controller didReceiveScriptMessage:(WKScriptMessage *)msg {
    if (self.busy || !msg.frameInfo.mainFrame || ![msg.body isKindOfClass:NSDictionary.class]) return;
    NSString *action = msg.body[@"action"];
    if ([@[@"demo",@"file",@"folder"] containsObject:action]) { [self select:action]; return; }
    if (![@[@"scan",@"history",@"show",@"export"] containsObject:action]) return;
    NSNumber *job = nil;
    if ([action isEqual:@"show"] || [action isEqual:@"export"]) {
        job = msg.body[@"job"];
        if (![job isKindOfClass:NSNumber.class] || job.longLongValue < 1) return;
    }
    self.busy = YES;
    NSString *target = self.target;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0), ^{
        @autoreleasepool {
            NSDictionary *answer = [self perform:action job:job target:target];
            dispatch_async(dispatch_get_main_queue(), ^{
                self.busy = NO;
                if (answer[@"open"]) {
                    BOOL ok = [NSWorkspace.sharedWorkspace openURL:answer[@"open"]];
                    [self send:ok ? @{} : @{@"error":@"Could not open the saved report."}];
                } else [self send:answer];
            });
        }
    });
}
@end

int main(void) {
    @autoreleasepool {
        NSApplication *app = NSApplication.sharedApplication;
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];
        __attribute__((objc_precise_lifetime)) Guardian *delegate = [Guardian new];
        app.delegate = delegate;
        [app run];
    }
    return 0;
}
