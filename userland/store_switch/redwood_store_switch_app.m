/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 GIT-LINCC & contributors */
/* Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26 */
/*
 * RedwoodStoreSwitch.app ("商店分身") — Native iOS 26 UIKit App Store Multi-Region Hot Switcher.
 *
 * UX features:
 *  - Shows all saved App Store (iTunesStore) accounts with region flag, storefront code,
 *    masked Apple ID, Token/Cookie/FairPlay readiness badges.
 *  - 1-tap row selection: instantly hot-switches active App Store account & opens App Store
 *    with zero password re-entry and zero iCloud impact.
 *  - "+ 添加新地区账号": safe-parks current account (preserving Token + Cookies via accountsd
 *    park_guard hook) and opens native App Store sign-in page.
 *  - "桌面分身秒切模式" (Quick-Flip Mode): when >= 2 accounts exist, tapping the Home Screen
 *    icon directly flips to the other region and jumps straight into App Store.
 *  - Dynamic Home Screen Quick Actions (long-press icon on SpringBoard): jump directly to any
 *    saved region or open the account manager.
 */
#import <UIKit/UIKit.h>
#import "rw_store_switch_engine.h"

static NSString *const kShortcutPrefixSwitch = @"com.redwood.storeswitch.switch.";
static NSString *const kShortcutManage = @"com.redwood.storeswitch.manage";

@interface RWStoreSwitchViewController : UITableViewController
@property (nonatomic, strong) NSArray<RWStoreAccountSlot *> *slots;
@property (nonatomic, assign) BOOL parkReady;
@property (nonatomic, assign) BOOL busy;
- (void)reloadDataAndShortcuts;
- (void)performSwitchToIdentifier:(NSString *)identifier;
@end

@implementation RWStoreSwitchViewController

- (instancetype)init
{
	return [super initWithStyle:UITableViewStyleInsetGrouped];
}

- (void)viewDidLoad
{
	[super viewDidLoad];
	self.title = @"商店分身";
	self.navigationController.navigationBar.prefersLargeTitles = YES;

	UIRefreshControl *rc = [[UIRefreshControl alloc] init];
	[rc addTarget:self action:@selector(reloadDataAndShortcuts) forControlEvents:UIControlEventValueChanged];
	self.refreshControl = rc;

	self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
	    initWithTitle:@"打开商店"
	            style:UIBarButtonItemStyleDone
	           target:self
	           action:@selector(openStoreTapped)];

	NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
	[nc addObserver:self
	       selector:@selector(handleForegroundRefresh:)
	           name:UIApplicationWillEnterForegroundNotification
	         object:nil];
	[nc addObserver:self
	       selector:@selector(handleForegroundRefresh:)
	           name:UIApplicationDidBecomeActiveNotification
	         object:nil];

	[self reloadDataAndShortcuts];
}

- (void)dealloc
{
	[[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)handleForegroundRefresh:(NSNotification *)note
{
	(void)note;
	if (!self.busy) {
		[self reloadDataAndShortcuts];
	}
}

- (void)viewWillAppear:(BOOL)animated
{
	[super viewWillAppear:animated];
	[self reloadDataAndShortcuts];
}

- (void)reloadDataAndShortcuts
{
	RWStoreSwitchEngine *eng = [RWStoreSwitchEngine sharedEngine];
	self.slots = [eng listAccounts:nil] ?: @[];
	self.parkReady = [eng isParkGuardHookReady:NULL];
	[self updateHomeScreenShortcuts];
	[self.tableView reloadData];
	if (self.refreshControl.isRefreshing) {
		[self.refreshControl endRefreshing];
	}
}

- (void)updateHomeScreenShortcuts
{
	NSMutableArray<UIApplicationShortcutItem *> *items = [NSMutableArray array];
	for (RWStoreAccountSlot *s in self.slots) {
		if (items.count >= 3) break;
		NSString *title = s.alias.length > 0
		    ? [NSString stringWithFormat:@"%@ %@", s.regionFlag, s.alias]
		    : [NSString stringWithFormat:@"%@ %@", s.regionFlag, s.regionName];
		NSString *sub = s.active ? @"当前活跃 · 直接打开" : @"秒切并打开 App Store";
		UIApplicationShortcutIcon *icon = [UIApplicationShortcutIcon iconWithSystemImageName:
		    s.active ? @"checkmark.circle.fill" : @"arrow.triangle.2.circlepath.circle.fill"];
		UIApplicationShortcutItem *item = [[UIApplicationShortcutItem alloc]
		    initWithType:[kShortcutPrefixSwitch stringByAppendingString:s.identifier]
		  localizedTitle:title
		localizedSubtitle:sub
		            icon:icon
		        userInfo:@{ @"id": s.identifier }];
		[items addObject:item];
	}
	UIApplicationShortcutItem *mgr = [[UIApplicationShortcutItem alloc]
	    initWithType:kShortcutManage
	  localizedTitle:@"管理商店账号"
	localizedSubtitle:@"添加新地区或重命名"
	            icon:[UIApplicationShortcutIcon iconWithSystemImageName:@"slider.horizontal.3"]
	        userInfo:nil];
	[items addObject:mgr];
	[UIApplication sharedApplication].shortcutItems = items;
}

- (void)showAlertTitle:(NSString *)title message:(NSString *)msg
{
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:title
	                                                            message:msg
	                                                     preferredStyle:UIAlertControllerStyleAlert];
	[ac addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleDefault handler:nil]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (void)openAppStoreForeground
{
	if (![[RWStoreSwitchEngine sharedEngine] openAppStore]) {
		NSURL *u = [NSURL URLWithString:@"itms-apps://"];
		if (u != nil) {
			[[UIApplication sharedApplication] openURL:u options:@{} completionHandler:nil];
		}
	}
}

- (void)openStoreTapped
{
	[self openAppStoreForeground];
}

- (void)performSwitchToIdentifier:(NSString *)identifier
{
	if (self.busy || identifier.length == 0) return;
	self.busy = YES;
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
		NSError *err = nil;
		BOOL ok = [[RWStoreSwitchEngine sharedEngine] switchToIdentifier:identifier
		                                                         openApp:NO
		                                                   bounceDaemons:YES
		                                                           error:&err];
		dispatch_async(dispatch_get_main_queue(), ^{
			self.busy = NO;
			[self reloadDataAndShortcuts];
			if (ok) {
				[self openAppStoreForeground];
			} else {
				[self showAlertTitle:@"切换失败" message:err.localizedDescription ?: @"未知错误"];
			}
		});
	});
}

- (void)performQuickFlip
{
	if (self.busy) return;
	self.busy = YES;
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
		NSError *err = nil;
		RWStoreAccountSlot *target = nil;
		BOOL ok = [[RWStoreSwitchEngine sharedEngine] flipAccountAndOpenApp:NO
		                                                      bounceDaemons:YES
		                                                        switchedOut:&target
		                                                              error:&err];
		dispatch_async(dispatch_get_main_queue(), ^{
			self.busy = NO;
			[self reloadDataAndShortcuts];
			if (ok) {
				[self openAppStoreForeground];
			} else {
				[self showAlertTitle:@"无法一键互切" message:err.localizedDescription ?: @"未知错误"];
			}
		});
	});
}

- (void)performAddNewAccount
{
	if (self.busy) return;
	if (!self.parkReady) {
		[self showAlertTitle:@"保护模块未就绪"
		             message:@"当前 accountsd 尚未加载新版安全驻留保护钩子，已阻止操作以防误登出当前账号。请更新并重启镜像后再添加新账号。"];
		return;
	}
	UIAlertController *ac = [UIAlertController
	    alertControllerWithTitle:@"添加新地区 App Store 账号"
	                     message:@"将安全暂存当前账号（完整保留 Token 与 Cookie，不退出主 iCloud），随后自动打开原生 App Store 登录页。登录新账号后两个地区将自动并存，可随时免密秒切。"
	              preferredStyle:UIAlertControllerStyleAlert];
	[ac addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
	[ac addAction:[UIAlertAction actionWithTitle:@"继续并前往登录"
	                                       style:UIAlertActionStyleDefault
	                                     handler:^(UIAlertAction * _Nonnull action) {
		(void)action;
		self.busy = YES;
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			NSError *err = nil;
			BOOL ok = [[RWStoreSwitchEngine sharedEngine] parkActiveAccountAndOpenApp:NO error:&err];
			dispatch_async(dispatch_get_main_queue(), ^{
				self.busy = NO;
				[self reloadDataAndShortcuts];
				if (ok) {
					[self openAppStoreForeground];
				} else {
					[self showAlertTitle:@"安全暂存失败" message:err.localizedDescription ?: @"未知错误"];
				}
			});
		});
	}]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (void)promptRenameSlot:(RWStoreAccountSlot *)slot
{
	UIAlertController *ac = [UIAlertController
	    alertControllerWithTitle:@"设置账号备注"
	                     message:[NSString stringWithFormat:@"%@ %@ (%@)", slot.regionFlag, slot.regionName, slot.maskedUsername]
	              preferredStyle:UIAlertControllerStyleAlert];
	[ac addTextFieldWithConfigurationHandler:^(UITextField *tf) {
		tf.placeholder = @"例如：国区主力 / 美区 / 台区";
		tf.text = slot.alias;
		tf.clearButtonMode = UITextFieldViewModeWhileEditing;
	}];
	[ac addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
	[ac addAction:[UIAlertAction actionWithTitle:@"保存"
	                                       style:UIAlertActionStyleDefault
	                                     handler:^(UIAlertAction * _Nonnull action) {
		(void)action;
		NSString *name = ac.textFields.firstObject.text ?: @"";
		NSError *err = nil;
		if (![[RWStoreSwitchEngine sharedEngine] setAlias:name forIdentifier:slot.identifier error:&err]) {
			[self showAlertTitle:@"保存失败" message:err.localizedDescription ?: @"未知错误"];
		}
		[self reloadDataAndShortcuts];
	}]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (void)quickFlipSwitchChanged:(UISwitch *)sw
{
	NSError *err = nil;
	if (![[RWStoreSwitchEngine sharedEngine] setQuickFlipEnabled:sw.isOn error:&err]) {
		sw.on = !sw.isOn;
		[self showAlertTitle:@"设置失败" message:err.localizedDescription ?: @"未知错误"];
	}
}

#pragma mark - UITableViewDataSource

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView
{
	(void)tableView;
	return 3;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section
{
	(void)tableView;
	if (section == 0) return @"已保存的商店账号（点按即刻秒切）";
	if (section == 1) return @"快捷操作";
	return @"分身行为";
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section
{
	(void)tableView;
	if (section == 0) {
		return @"所有操作仅影响 App Store（iTunesStore），绝不触碰主 iCloud 与设备 ADI 身份；各区已装 App 天然并存，新账号首次下载自动签发 FairPlay 凭证。点击右侧信息按钮可重命名备注。";
	}
	if (section == 2) {
		return @"开启「桌面图标一键秒切」后，点击桌面「商店分身」图标会直接切到另一区并打开 App Store；长按桌面图标可随时直达指定地区或返回管理界面。";
	}
	return nil;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
	(void)tableView;
	if (section == 0) return (NSInteger)MAX((NSUInteger)1, self.slots.count);
	if (section == 1) return self.slots.count >= 2 ? 2 : 1;
	return 1;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath
{
	if (indexPath.section == 0) {
		UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:@"slot"];
		if (cell == nil) {
			cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"slot"];
		}
		if (self.slots.count == 0) {
			cell.textLabel.text = @"暂无活跃商店账号";
			cell.detailTextLabel.text = @"请在原生 App Store 登录后下拉刷新";
			cell.accessoryType = UITableViewCellAccessoryNone;
			cell.selectionStyle = UITableViewCellSelectionStyleNone;
			return cell;
		}
		RWStoreAccountSlot *s = self.slots[(NSUInteger)indexPath.row];
		cell.textLabel.text = s.active
		    ? [NSString stringWithFormat:@"%@  ·  当前活跃", s.displayTitle]
		    : s.displayTitle;
		cell.textLabel.font = s.active
		    ? [UIFont boldSystemFontOfSize:16.0]
		    : [UIFont systemFontOfSize:16.0 weight:UIFontWeightMedium];
		cell.textLabel.textColor = s.active ? [UIColor systemBlueColor] : [UIColor labelColor];

		NSString *tokTag = s.hasSecureToken ? @"免密就绪" : @"需重登";
		NSString *fpTag = s.hasFairPlayCred ? @"FP已签发" : @"首次下载自动签发";
		cell.detailTextLabel.text = [NSString stringWithFormat:@"%@ · %@ · %@ · %@",
		    s.maskedUsername,
		    s.storefrontPrefix.length > 0 ? s.storefrontPrefix : @"未定区",
		    tokTag, fpTag];
		cell.detailTextLabel.textColor = [UIColor secondaryLabelColor];
		cell.accessoryType = UITableViewCellAccessoryDetailButton;
		cell.selectionStyle = UITableViewCellSelectionStyleDefault;
		return cell;
	}

	if (indexPath.section == 1) {
		UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:@"action"];
		if (cell == nil) {
			cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"action"];
		}
		cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
		cell.selectionStyle = UITableViewCellSelectionStyleDefault;
		if (self.slots.count >= 2 && indexPath.row == 0) {
			cell.textLabel.text = @"⚡ 一键秒切另一地区并打开 App Store";
			cell.textLabel.textColor = [UIColor systemBlueColor];
			cell.detailTextLabel.text = @"自动切换至备用地区，无需密码";
		} else {
			cell.textLabel.text = @"＋ 添加新地区账号（保留当前号）";
			cell.textLabel.textColor = self.parkReady ? [UIColor systemGreenColor] : [UIColor secondaryLabelColor];
			cell.detailTextLabel.text = self.parkReady
			    ? @"安全暂存当前账号后打开原生 App Store 登录页"
			    : @"安全暂存保护模块待重启生效";
		}
		return cell;
	}

	UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:@"toggle"];
	if (cell == nil) {
		cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"toggle"];
	}
	cell.textLabel.text = @"桌面图标一键秒切另一区";
	cell.detailTextLabel.text = @"开启后轻点桌面图标直接切号进商店";
	cell.selectionStyle = UITableViewCellSelectionStyleNone;
	UISwitch *sw = [[UISwitch alloc] init];
	sw.on = [[RWStoreSwitchEngine sharedEngine] quickFlipEnabled];
	[sw addTarget:self action:@selector(quickFlipSwitchChanged:) forControlEvents:UIControlEventValueChanged];
	cell.accessoryView = sw;
	return cell;
}

#pragma mark - UITableViewDelegate

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath
{
	[tableView deselectRowAtIndexPath:indexPath animated:YES];
	if (indexPath.section == 0) {
		if (self.slots.count == 0) return;
		RWStoreAccountSlot *s = self.slots[(NSUInteger)indexPath.row];
		[self performSwitchToIdentifier:s.identifier];
	} else if (indexPath.section == 1) {
		if (self.slots.count >= 2 && indexPath.row == 0) {
			[self performQuickFlip];
		} else {
			[self performAddNewAccount];
		}
	}
}

- (void)tableView:(UITableView *)tableView accessoryButtonTappedForRowWithIndexPath:(NSIndexPath *)indexPath
{
	(void)tableView;
	if (indexPath.section == 0 && (NSUInteger)indexPath.row < self.slots.count) {
		[self promptRenameSlot:self.slots[(NSUInteger)indexPath.row]];
	}
}

@end

@interface RWStoreSwitchAppDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow *window;
@property (nonatomic, strong) RWStoreSwitchViewController *rootVC;
@property (nonatomic, assign) BOOL handledShortcutOnLaunch;
@end

@implementation RWStoreSwitchAppDelegate

- (BOOL)handleShortcutItem:(UIApplicationShortcutItem *)item
{
	if (item == nil) return NO;
	if ([item.type isEqualToString:kShortcutManage]) {
		[self.rootVC reloadDataAndShortcuts];
		return YES;
	}
	if ([item.type hasPrefix:kShortcutPrefixSwitch]) {
		NSString *ident = [item.type substringFromIndex:kShortcutPrefixSwitch.length];
		[self.rootVC performSwitchToIdentifier:ident];
		return YES;
	}
	return NO;
}

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions
{
	(void)application;
	self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
	self.rootVC = [[RWStoreSwitchViewController alloc] init];
	UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:self.rootVC];
	self.window.rootViewController = nav;
	[self.window makeKeyAndVisible];

	UIApplicationShortcutItem *sc = launchOptions[UIApplicationLaunchOptionsShortcutItemKey];
	if (sc != nil) {
		self.handledShortcutOnLaunch = YES;
		[self handleShortcutItem:sc];
		return NO;
	}

	/* Quick-Flip Mode: tapping Home Screen icon directly flips region & jumps to App Store */
	RWStoreSwitchEngine *eng = [RWStoreSwitchEngine sharedEngine];
	if ([eng quickFlipEnabled] && self.rootVC.slots.count >= 2) {
		dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 120LL * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
			[self.rootVC performQuickFlip];
		});
	}
	return YES;
}

- (void)applicationWillEnterForeground:(UIApplication *)application
{
	(void)application;
	if (self.rootVC != nil && !self.rootVC.busy) {
		[self.rootVC reloadDataAndShortcuts];
	}
}

- (void)application:(UIApplication *)application
performActionForShortcutItem:(UIApplicationShortcutItem *)shortcutItem
  completionHandler:(void (^)(BOOL))completionHandler
{
	(void)application;
	BOOL ok = [self handleShortcutItem:shortcutItem];
	if (completionHandler) completionHandler(ok);
}

@end

int
main(int argc, char *argv[])
{
	@autoreleasepool {
		return UIApplicationMain(argc, argv, nil, NSStringFromClass([RWStoreSwitchAppDelegate class]));
	}
}
