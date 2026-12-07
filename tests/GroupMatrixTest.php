<?php

namespace Apex\Autentica\Tests;

use Apex\Autentica\Core\Models\Group;
use Apex\Autentica\Core\Models\SystemResource;
use Apex\Autentica\Core\Services\GroupAdministration;

/**
 * The permission matrix and custom actions — 0.3.1.
 *
 * Saving the matrix rewrote each row from its six letters, so every custom permission
 * (`suspend`, `impersonate`…) on a saved row was silently revoked. Now a resource not given
 * customs keeps its own, a resource given customs gets exactly those, and customsFor()
 * reads them back.
 */
class GroupMatrixTest extends TestCase
{
    private GroupAdministration $groups;
    private Group $group;
    private SystemResource $tenants;

    protected function setUp(): void
    {
        parent::setUp();

        $this->loadMigrationsFrom(__DIR__.'/../database/tenant/migrations/core');
        $this->groups = $this->app->make(GroupAdministration::class);
        $this->group = Group::create(['name' => 'Support']);
        $this->tenants = SystemResource::createOrUpdate(['identifier' => 'tenants', 'name' => 'Tenants', 'type' => 'page']);
        $this->group->grantPermission($this->tenants, ['read', 'suspend', 'impersonate']);
    }

    public function test_saving_the_letters_keeps_custom_actions(): void
    {
        $this->groups->setMatrix($this->group, ['tenants' => 'ru']);

        $this->assertSame(['tenants' => ['suspend', 'impersonate']], $this->groups->customsFor(collect([$this->group]))[$this->group->id]);
        $this->assertSame('ru', $this->groups->matrixFor(collect([$this->group]))[$this->group->id]['tenants']);
    }

    public function test_customs_given_replace_the_old_ones(): void
    {
        $this->groups->setMatrix($this->group, ['tenants' => 'r'], ['tenants' => ['impersonate']]);
        $this->assertSame(['tenants' => ['impersonate']], $this->groups->customsFor(collect([$this->group]))[$this->group->id]);

        $this->groups->setMatrix($this->group, ['tenants' => 'r'], ['tenants' => []]);
        $this->assertSame([], $this->groups->customsFor(collect([$this->group]))[$this->group->id]);
    }

    public function test_no_letters_and_no_customs_removes_the_row_but_a_custom_alone_keeps_it(): void
    {
        $this->groups->setMatrix($this->group, ['tenants' => ''], ['tenants' => ['suspend']]);
        $this->assertSame(['tenants' => ['suspend']], $this->groups->customsFor(collect([$this->group]))[$this->group->id]);

        $this->groups->setMatrix($this->group, ['tenants' => ''], ['tenants' => []]);
        $this->assertArrayNotHasKey('tenants', $this->groups->matrixFor(collect([$this->group]))[$this->group->id]);
    }
}
